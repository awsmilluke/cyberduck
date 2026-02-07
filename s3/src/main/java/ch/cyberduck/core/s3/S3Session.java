package ch.cyberduck.core.s3;

/*
 * Copyright (c) 2002-2010 David Kocher. All rights reserved.
 *
 * http://cyberduck.ch/
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * Bug fixes, suggestions and comments should be sent to:
 * dkocher@cyberduck.ch
 */

import ch.cyberduck.core.Credentials;
import ch.cyberduck.core.DisabledListProgressListener;
import ch.cyberduck.core.Host;
import ch.cyberduck.core.HostKeyCallback;
import ch.cyberduck.core.ListService;
import ch.cyberduck.core.LoginCallback;
import ch.cyberduck.core.Path;
import ch.cyberduck.core.PathContainerService;
import ch.cyberduck.core.Profile;
import ch.cyberduck.core.Scheme;
import ch.cyberduck.core.TemporaryAccessTokens;
import ch.cyberduck.core.UrlProvider;
import ch.cyberduck.core.auth.AWSSessionCredentialsRetriever;
import ch.cyberduck.core.cdn.Distribution;
import ch.cyberduck.core.cdn.DistributionConfiguration;
import ch.cyberduck.core.cloudfront.CloudFrontDistributionConfigurationPreloader;
import ch.cyberduck.core.cloudfront.WebsiteCloudFrontDistributionConfiguration;
import ch.cyberduck.core.exception.BackgroundException;
import ch.cyberduck.core.exception.LoginCanceledException;
import ch.cyberduck.core.features.*;
import ch.cyberduck.core.http.CustomServiceUnavailableRetryStrategy;
import ch.cyberduck.core.http.HttpSession;
import ch.cyberduck.core.kms.KMSEncryptionFeature;
import ch.cyberduck.core.oauth.OAuth2AuthorizationService;
import ch.cyberduck.core.oauth.OAuth2RequestInterceptor;
import ch.cyberduck.core.proxy.ProxyFinder;
import ch.cyberduck.core.restore.Glacier;
import ch.cyberduck.core.shared.DefaultPathHomeFeature;
import ch.cyberduck.core.shared.DelegatingHomeFeature;
import ch.cyberduck.core.shared.DisabledBulkFeature;
import ch.cyberduck.core.ssl.DefaultX509KeyManager;
import ch.cyberduck.core.ssl.DisabledX509TrustManager;
import ch.cyberduck.core.ssl.X509KeyManager;
import ch.cyberduck.core.ssl.X509TrustManager;
import ch.cyberduck.core.sts.STSAssumeRoleCredentialsStrategy;
import ch.cyberduck.core.sts.STSAssumeRoleWithWebIdentityCredentialsStrategy;
import ch.cyberduck.core.sts.STSAuthorizationService;
import ch.cyberduck.core.sts.STSGetSessionTokenCredentialsStrategy;
import ch.cyberduck.core.threading.CancelCallback;

import org.apache.commons.lang3.StringUtils;
import org.apache.http.HttpHeaders;
import org.apache.http.HttpHost;
import org.apache.http.HttpRequest;
import org.apache.http.HttpRequestInterceptor;
import org.apache.http.client.methods.HttpGet;
import org.apache.http.client.methods.HttpPost;
import org.apache.http.client.methods.HttpPut;
import org.apache.http.impl.client.HttpClientBuilder;
import org.apache.http.protocol.HTTP;
import org.apache.http.protocol.HttpContext;
import org.apache.http.protocol.HttpCoreContext;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.jets3t.service.ServiceException;
import org.jets3t.service.impl.rest.XmlResponsesSaxParser;
import org.jets3t.service.impl.rest.httpclient.RegionEndpointCache;
import org.jets3t.service.utils.SignatureUtils;

import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import static com.amazonaws.services.s3.Headers.REQUESTER_PAYS_HEADER;
import static com.amazonaws.services.s3.Headers.S3_ALTERNATE_DATE;

public class S3Session extends HttpSession<RequestEntityRestStorageService> {
    private static final Logger log = LogManager.getLogger(S3Session.class);

    private final S3AccessControlListFeature acl = new S3AccessControlListFeature(this);

    private final Versioning versioning = preferences.getBoolean("s3.versioning.enable")
            ? new S3VersioningFeature(this, acl) : null;

    private final RegionEndpointCache regions = new RegionEndpointCache();

    private final Glacier glacier = new Glacier(this, new S3LocationFeature(this, regions), trust, key);

    private final Encryption encryption = S3Session.isAwsHostname(host.getHostname())
            ? new KMSEncryptionFeature(this, new S3LocationFeature(this, regions), acl, trust, key) : null;

    private final WebsiteCloudFrontDistributionConfiguration cloudfront = new WebsiteCloudFrontDistributionConfiguration(this,
            new S3LocationFeature(this, regions), trust, key) {
        @Override
        public Distribution read(final Path container, final Distribution.Method method, final LoginCallback prompt) throws BackgroundException {
            final Distribution distribution = super.read(container, method, prompt);
            log.debug("Cache distribution {}", distribution);
            // Replace previously cached value
            final Set<Distribution> cached = distributions.getOrDefault(container, new HashSet<>());
            cached.add(distribution);
            distributions.put(container, cached);
            return distribution;
        }
    };

    private final Map<Path, Set<Distribution>> distributions = new ConcurrentHashMap<>();
    private final CloudFrontDistributionConfigurationPreloader scheduler = new CloudFrontDistributionConfigurationPreloader(this);

    private S3CredentialsStrategy authentication;

    /**
     * Cached data source type for Access Point connections.
     * Values: S3, FSX_ONTAP, FSX_OPENZFS, or null if not an Access Point.
     */
    private volatile String accessPointDataSourceType;

    private final S3Protocol.AuthenticationHeaderSignatureVersion authenticationHeaderSignatureVersion
            = S3Protocol.AuthenticationHeaderSignatureVersion.getDefault(host.getProtocol());

    public S3Session(final Host host) {
        super(host, new S3BucketHostnameTrustManager(new DisabledX509TrustManager(), host.getHostname()), new DefaultX509KeyManager());
    }

    public S3Session(final Host host, final X509TrustManager trust, final X509KeyManager key) {
        super(host, new S3BucketHostnameTrustManager(trust, host.getHostname()), key);
    }

    @Override
    protected void logout() throws BackgroundException {
        scheduler.shutdown(false);
        super.logout();
    }

    @Override
    public void disconnect() throws BackgroundException {
        try {
            if(client != null) {
                client.shutdown();
            }
        }
        catch(ServiceException e) {
            throw new S3ExceptionMappingService().map(e);
        }
        finally {
            super.disconnect();
        }
    }

    protected XmlResponsesSaxParser getXmlResponseSaxParser() throws ServiceException {
        return new XmlResponsesSaxParser(client.getConfiguration(), false);
    }

    public S3CredentialsStrategy getAuthentication() {
        return authentication;
    }

    /**
     * Returns the cached Access Point data source type.
     * <p>
     * This value is populated during login when connecting via an Access Point hostname.
     * Possible values:
     * <ul>
     *   <li>{@code S3} - Standard S3 bucket-backed Access Point</li>
     *   <li>{@code FSX_ONTAP} - FSx for NetApp ONTAP-backed Access Point</li>
     *   <li>{@code FSX_OPENZFS} - FSx for OpenZFS-backed Access Point</li>
     *   <li>{@code null} - Not connected via Access Point</li>
     * </ul>
     *
     * @return The data source type, or null if not an Access Point connection
     */
    public String getAccessPointDataSourceType() {
        return accessPointDataSourceType;
    }

    /**
     * @return the identifier for the signature algorithm.
     */
    protected String getSignatureIdentifier() {
        return "AWS";
    }

    public S3Protocol.AuthenticationHeaderSignatureVersion getSignatureVersion() {
        return authenticationHeaderSignatureVersion;
    }

    /**
     * @return header prefix for general Google Storage headers: x-goog-.
     */
    protected String getRestHeaderPrefix() {
        return "x-amz-";
    }

    /**
     * @return header prefix for Google Storage metadata headers: x-goog-meta-.
     */
    protected String getRestMetadataPrefix() {
        return "x-amz-meta-";
    }

    @Override
    protected RequestEntityRestStorageService connect(final ProxyFinder proxy, final HostKeyCallback hostkey, final LoginCallback prompt, final CancelCallback cancel) throws BackgroundException {
        final HttpClientBuilder configuration = builder.build(proxy, this, prompt);
        authentication = this.configureCredentialsStrategy(configuration, prompt);
        log.debug("Configured authentication strategy {}", authentication);
        configuration.setServiceUnavailableRetryStrategy(new CustomServiceUnavailableRetryStrategy(host,
                new S3AuthenticationResponseInterceptor(authentication)));
        if(preferences.getBoolean("s3.upload.expect-continue")) {
            final String header = HTTP.EXPECT_DIRECTIVE;
            log.debug("Add request handler for {}", header);
            configuration.addInterceptorLast(new HttpRequestInterceptor() {
                @Override
                public void process(final HttpRequest request, final HttpContext context) {
                    if(HttpPut.METHOD_NAME.equals(request.getRequestLine().getMethod())) {
                        // #7621
                        request.addHeader(header, HTTP.EXPECT_CONTINUE);
                    }
                }
            });
        }
        if(preferences.getBoolean("s3.bucket.requesterpays")) {
            // Only for AWS
            if(S3Session.isAwsHostname(host.getHostname())) {
                final String header = REQUESTER_PAYS_HEADER;
                log.debug("Add request handler for {}", header);
                configuration.addInterceptorLast(new HttpRequestInterceptor() {
                    @Override
                    public void process(final HttpRequest request, final HttpContext context) {
                        // Downloading Objects in Requester Pays Buckets
                        if(HttpGet.METHOD_NAME.equals(request.getRequestLine().getMethod()) || HttpPost.METHOD_NAME.equals(request.getRequestLine().getMethod())) {
                            // For GET and POST requests, include x-amz-request-payer : requester in the header
                            request.addHeader(header, "requester");
                        }
                    }
                });
            }
        }
        configuration.addInterceptorLast(new HttpRequestInterceptor() {
            @Override
            public void process(final HttpRequest request, final HttpContext context) {
                // Ensure the required Host header is set prior to signing.
                final HttpHost host = (HttpHost) context.getAttribute(HttpCoreContext.HTTP_TARGET_HOST);
                if(host != null) {
                    if(host.getPort() == S3Session.this.host.getProtocol().getScheme().getPort()) {
                        request.setHeader(HttpHeaders.HOST, host.getHostName());
                    }
                    else {
                        request.setHeader(HttpHeaders.HOST, host.toHostString());
                    }
                }
            }
        });
        configuration.addInterceptorLast(new HttpRequestInterceptor() {
            @Override
            public void process(final HttpRequest request, final HttpContext context) {
                request.setHeader(S3_ALTERNATE_DATE, SignatureUtils.formatAwsFlavouredISO8601Date(client.getCurrentTimeWithOffset()));
            }
        });
        switch(authenticationHeaderSignatureVersion) {
            case AWS4HMACSHA256:
                configuration.addInterceptorLast(new S3AWS4SignatureRequestInterceptor(this));
                break;
            case AWS2:
                configuration.addInterceptorLast(new S3AWS2SignatureRequestInterceptor(this));
                break;
        }
        final RequestEntityRestStorageService client = new RequestEntityRestStorageService(this, configuration);
        client.setRegionEndpointCache(regions);
        return client;
    }

    protected S3CredentialsStrategy configureCredentialsStrategy(final HttpClientBuilder configuration,
                                                                 final LoginCallback prompt) throws LoginCanceledException {
        if(host.getProtocol().isOAuthConfigurable()) {
            final OAuth2RequestInterceptor oauth = new OAuth2RequestInterceptor(configuration.build(), host, prompt)
                    .withRedirectUri(host.getProtocol().getOAuthRedirectUrl());
            if(host.getProtocol().getAuthorization() != null) {
                oauth.withFlowType(OAuth2AuthorizationService.FlowType.valueOf(host.getProtocol().getAuthorization()));
            }
            log.debug("Add interceptor {}", oauth);
            configuration.addInterceptorLast(oauth);
            final S3CredentialsStrategy strategy
                    = new STSAssumeRoleWithWebIdentityCredentialsStrategy(oauth, host, trust, key, prompt);
            log.debug("Return authenticator {}", strategy);
            return strategy;
        }
        if(S3Session.isAwsHostname(host.getHostname())) {
            // Try auto-configure
            final String context = preferences.getProperty(Profile.CONTEXT_KEY);
            if(Scheme.isURL(context)) {
                log.debug("Auto-configure credentials from HTTP endpoint {}", context);
                // Fetch temporary session token from instance metadata
                return new AWSSessionCredentialsRetriever(trust, key, context);
            }
        }
        if(host.getProtocol().isRoleConfigurable() || host.getProperty(Profile.STS_ROLE_ARN_PROPERTY_KEY) != null) {
            final S3CredentialsStrategy strategy = new STSAssumeRoleCredentialsStrategy(host, trust, key, prompt);
            log.debug("Return authenticator {}", strategy);
            return strategy;
        }
        if(host.getProtocol().isMultiFactorConfigurable() || host.getProperty(Profile.STS_MFA_ARN_PROPERTY_KEY) != null) {
            final S3CredentialsStrategy strategy = new STSGetSessionTokenCredentialsStrategy(host, trust, key, prompt);
            log.debug("Return authenticator {}", strategy);
            return strategy;
        }
        // Keep copy of credentials
        final Credentials credentials = host.getCredentials();
        if(credentials.isTokenAuthentication()) {
            return () -> credentials;
        }
        credentials.setTokens(new TemporaryAccessTokens(host.getCredentials().getUsername(), host.getCredentials().getPassword()));
        return () -> credentials;
    }

    @Override
    public void login(final LoginCallback prompt, final CancelCallback cancel) throws BackgroundException {
        final Credentials credentials = authentication.get();
        final Path home = new DelegatingHomeFeature(new DefaultPathHomeFeature(host)).find();
        
        // Check if connecting via Access Point
        if(S3AccessPointHostnameParser.isAccessPointHostname(host.getHostname())) {
            // Extract region from Access Point hostname for regional STS endpoint
            final String region = S3AccessPointHostnameParser.extractRegion(host.getHostname());
            if(!credentials.isAnonymousLogin()) {
                // Verify credentials using STS GetCallerIdentity with regional endpoint
                new STSAuthorizationService(host, trust, key, prompt, region).getCallerIdentity(credentials);
            }
            // Cache region from Access Point hostname
            if(region != null) {
                log.debug("Set region to {} from Access Point hostname", region);
                preferences.setProperty("s3.location", region);
            }
            // Detect and cache the Access Point data source type
            this.detectAccessPointDataSourceType(region);
            // For Access Points, we've verified credentials via STS
            // Skip object listing during login - it will happen when browsing
            return;
        }
        
        if(S3Session.isAwsHostname(host.getHostname(), false)) {
            if(StringUtils.isEmpty(RequestEntityRestStorageService.findBucketInHostname(host))) {
                if(!credentials.isAnonymousLogin()) {
                    // Returns details about the IAM user or role whose credentials are used to call the operation.
                    // No permissions are required to perform this operation.
                    new STSAuthorizationService(host, trust, key, prompt).getCallerIdentity(credentials);
                    return;
                }
            }
        }
        if(home.isRoot() && StringUtils.isEmpty(RequestEntityRestStorageService.findBucketInHostname(host))) {
            log.debug("Skip querying region for {}", home);
            new S3ListService(this, acl).list(home, new DisabledListProgressListener());
        }
        else {
            final Location.Name location = new S3LocationFeature(this, regions).getLocation(home);
            log.debug("Retrieved region {}", location);
            if(!Location.unknown.equals(location)) {
                log.debug("Set default region to {} determined from {}", location, home);
                preferences.setProperty("s3.location", location.getIdentifier());
            }
        }
    }

    /**
     * Detects and caches the data source type for an Access Point connection.
     * <p>
     * For standard Access Point hostnames (containing account ID), this method calls
     * the S3 Control GetAccessPoint API to retrieve the actual data source type.
     * For alias hostnames, it uses pattern matching to detect FSx-backed Access Points.
     *
     * @param region The AWS region extracted from the Access Point hostname
     */
    private void detectAccessPointDataSourceType(final String region) {
        final String hostname = host.getHostname();
        
        // For alias hostnames, detect from the hostname pattern
        if(S3AccessPointHostnameParser.isAccessPointAlias(hostname)) {
            if(S3AccessPointHostnameParser.isFsxBackedAccessPoint(hostname)) {
                // FSx-backed alias detected, but we can't distinguish ONTAP vs OpenZFS from alias alone
                // Try to call the API if we have the account ID, otherwise default to FSX_ONTAP
                log.debug("Detected FSx-backed Access Point from alias hostname: {}", hostname);
                this.accessPointDataSourceType = S3AccessPointService.DATA_SOURCE_FSX_ONTAP;
            }
            else {
                this.accessPointDataSourceType = S3AccessPointService.DATA_SOURCE_S3;
            }
            log.debug("Set Access Point data source type to {} from alias pattern", accessPointDataSourceType);
            return;
        }
        
        // For standard hostnames, call the S3 Control API
        final String accessPointName = S3AccessPointHostnameParser.extractAccessPointName(hostname);
        final String accountId = S3AccessPointHostnameParser.extractAccountId(hostname);
        
        if(accessPointName != null && accountId != null && region != null) {
            try {
                final S3AccessPointService service = new S3AccessPointService(this);
                this.accessPointDataSourceType = service.getDataSourceType(accessPointName, accountId, region);
                log.debug("Retrieved Access Point data source type {} from API", accessPointDataSourceType);
            }
            catch(BackgroundException e) {
                log.warn("Failed to retrieve Access Point data source type, defaulting to S3: {}", e.getMessage());
                this.accessPointDataSourceType = S3AccessPointService.DATA_SOURCE_S3;
            }
        }
        else {
            log.debug("Could not extract Access Point details from hostname, defaulting to S3");
            this.accessPointDataSourceType = S3AccessPointService.DATA_SOURCE_S3;
        }
    }

    /**
     * Determines if the hostname is a valid AWS S3 hostname.
     * <p>
     * This method checks if the hostname matches any of the following patterns:
     * <ul>
     *   <li>Standard S3 bucket hostnames (e.g., s3.amazonaws.com, bucket.s3.region.amazonaws.com)</li>
     *   <li>S3 Access Point hostnames (e.g., name-accountid.s3-accesspoint.region.amazonaws.com)</li>
     *   <li>S3 Access Point alias hostnames (e.g., alias-s3alias.s3.region.amazonaws.com)</li>
     *   <li>China region hostnames (ending in .amazonaws.com.cn)</li>
     * </ul>
     *
     * @param hostname The hostname to check
     * @return true if the hostname is a valid AWS S3 hostname (including China regions)
     */
    public static boolean isAwsHostname(final String hostname) {
        return isAwsHostname(hostname, true);
    }

    /**
     * Determines if the hostname is a valid AWS S3 hostname.
     * <p>
     * This method checks if the hostname matches any of the following patterns:
     * <ul>
     *   <li>Standard S3 bucket hostnames (e.g., s3.amazonaws.com, bucket.s3.region.amazonaws.com)</li>
     *   <li>S3 Access Point hostnames (e.g., name-accountid.s3-accesspoint.region.amazonaws.com)</li>
     *   <li>S3 Access Point alias hostnames (e.g., alias-s3alias.s3.region.amazonaws.com)</li>
     *   <li>China region hostnames (ending in .amazonaws.com.cn) - only when cn parameter is true</li>
     * </ul>
     *
     * @param hostname The hostname to check
     * @param cn       If true, also matches China region hostnames (.amazonaws.com.cn);
     *                 if false, excludes China region hostnames
     * @return true if the hostname is a valid AWS S3 hostname
     */
    public static boolean isAwsHostname(final String hostname, boolean cn) {
        // Check for Access Point hostname first
        if(S3AccessPointHostnameParser.isAccessPointHostname(hostname)) {
            if(cn) {
                return true;
            }
            return !S3AccessPointHostnameParser.isChinaRegion(hostname);
        }
        // Existing bucket hostname patterns (unchanged)
        if(cn) {
            // Matches s3.amazonaws.com
            // Matches s3.cn-north-1.amazonaws.com.cn
            // Matches s3.cn-northwest-1.amazonaws.com.cn
            // Matches s3-us-gov-west-1.amazonaws.com
            return hostname.matches("([a-z0-9\\-]+\\.)?s3(\\.dualstack)?(\\.[a-z0-9\\-]+)?(\\.vpce)?\\.amazonaws\\.com(\\.cn)?");
        }
        return hostname.matches("([a-z0-9\\-]+\\.)?s3(\\.dualstack)?(\\.[a-z0-9\\-]+)?(\\.vpce)?\\.amazonaws\\.com");
    }

    /**
     * Determines if the hostname is an S3 Access Point hostname.
     *
     * @param hostname The hostname to check
     * @return true if the hostname matches any Access Point pattern
     */
    public static boolean isAccessPointHostname(final String hostname) {
        return S3AccessPointHostnameParser.isAccessPointHostname(hostname);
    }

    @Override
    @SuppressWarnings("unchecked")
    public <T> T _getFeature(final Class<T> type) {
        if(type == ListService.class) {
            return (T) new S3ListService(this, acl);
        }
        if(type == Read.class) {
            return (T) new S3ReadFeature(this);
        }
        if(type == MultipartWrite.class) {
            if(S3Session.isAwsHostname(host.getHostname())) {
                return (T) new S3MultipartWriteFeature(this, acl);
            }
            return (T) new S3MultipartWriteFeature(this, acl);
        }
        if(type == Write.class) {
            return (T) new S3WriteFeature(this, acl);
        }
        if(type == Upload.class) {
            return (T) new S3ThresholdUploadService(this, acl);
        }
        if(type == Directory.class) {
            return (T) new S3DirectoryFeature(this, acl);
        }
        if(type == Move.class) {
            return (T) new S3MoveFeature(this, acl);
        }
        if(type == Copy.class) {
            if(S3Session.isAwsHostname(host.getHostname())) {
                return (T) new S3ThresholdCopyFeature(this);
            }
            return (T) new S3CopyFeature(this, acl);
        }
        if(type == Delete.class) {
            if(S3Session.isAwsHostname(host.getHostname())) {
                return (T) new S3ThresholdDeleteFeature(this, acl);
            }
            return (T) new S3DefaultDeleteFeature(this, acl);
        }
        if(type == AclPermission.class) {
            return (T) acl;
        }
        if(type == Headers.class) {
            return (T) new S3MetadataFeature(this, acl);
        }
        if(type == Metadata.class) {
            return (T) new S3MetadataFeature(this, acl);
        }
        if(type == Touch.class) {
            return (T) new S3TouchFeature(this, acl);
        }
        if(type == Location.class) {
            return (T) new S3LocationFeature(this, regions);
        }
        if(type == Versioning.class) {
            return (T) versioning;
        }
        if(type == Logging.class) {
            return (T) new S3LoggingFeature(this);
        }
        if(type == Lifecycle.class) {
            return (T) new S3LifecycleConfiguration(this);
        }
        if(type == Encryption.class) {
            return (T) encryption;
        }
        if(type == Redundancy.class) {
            return (T) new S3StorageClassFeature(this, acl);
        }
        if(type == DistributionConfiguration.class) {
            return (T) cloudfront;
        }
        if(type == UrlProvider.class) {
            return (T) new S3UrlProvider(this, distributions);
        }
        if(type == Share.class) {
            return (T) new S3PublicUrlProvider(this, acl);
        }
        if(type == Find.class) {
            return (T) new S3FindFeature(this, acl);
        }
        if(type == AttributesFinder.class) {
            return (T) new S3AttributesFinderFeature(this, acl);
        }
        if(type == TransferAcceleration.class) {
            // Only for AWS. Disable transfer acceleration for AWS GovCloud
            if(host.getHostname().endsWith(preferences.getProperty("s3.hostname.default"))) {
                return (T) new S3TransferAccelerationService(this);
            }
            return null;
        }
        if(type == Bulk.class) {
            if(preferences.getBoolean("s3.accelerate.enable")) {
                // Only for AWS. Disable transfer acceleration for AWS GovCloud
                if(host.getHostname().endsWith(preferences.getProperty("s3.hostname.default"))) {
                    return (T) new S3BulkTransferAccelerationFeature(this, new S3TransferAccelerationService(this));
                }
            }
            return (T) new DisabledBulkFeature();
        }
        if(type == Search.class) {
            return (T) new S3SearchFeature(this, acl);
        }
        if(type == Scheduler.class) {
            if(preferences.getBoolean("s3.cloudfront.preload.enable")) {
                return (T) scheduler;
            }
        }
        if(type == Restore.class) {
            return (T) glacier;
        }
        if(type == Timestamp.class) {
            if(preferences.getBoolean("s3.timestamp.enable")) {
                return (T) new S3TimestampFeature(this);
            }
            return null;
        }
        if(type == PathContainerService.class) {
            return (T) new S3PathContainerService(host);
        }
        return super._getFeature(type);
    }
}
