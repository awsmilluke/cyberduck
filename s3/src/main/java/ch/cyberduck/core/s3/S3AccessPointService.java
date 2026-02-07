package ch.cyberduck.core.s3;

/*
 * Copyright (c) 2002-2024 iterate GmbH. All rights reserved.
 * https://cyberduck.io/
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 */

import ch.cyberduck.core.Credentials;
import ch.cyberduck.core.exception.AccessDeniedException;
import ch.cyberduck.core.exception.BackgroundException;
import ch.cyberduck.core.exception.InteroperabilityException;
import ch.cyberduck.core.exception.NotfoundException;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.AwsCredentialsProvider;
import software.amazon.awssdk.auth.credentials.AwsSessionCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3control.S3ControlClient;
import software.amazon.awssdk.services.s3control.model.GetAccessPointRequest;
import software.amazon.awssdk.services.s3control.model.GetAccessPointResponse;
import software.amazon.awssdk.services.s3control.model.S3ControlException;

import java.net.URI;

/**
 * Service for retrieving S3 Access Point metadata using the S3 Control API.
 * <p>
 * This service is used to determine the data source type of an Access Point,
 * which can be S3 (standard bucket), FSX_ONTAP, or FSX_OPENZFS.
 */
public class S3AccessPointService {
    private static final Logger log = LogManager.getLogger(S3AccessPointService.class);

    /**
     * Data source type for standard S3 bucket-backed Access Points.
     */
    public static final String DATA_SOURCE_S3 = "S3";

    /**
     * Data source type for FSx for NetApp ONTAP-backed Access Points.
     */
    public static final String DATA_SOURCE_FSX_ONTAP = "FSX_ONTAP";

    /**
     * Data source type for FSx for OpenZFS-backed Access Points.
     */
    public static final String DATA_SOURCE_FSX_OPENZFS = "FSX_OPENZFS";

    private final S3Session session;

    public S3AccessPointService(final S3Session session) {
        this.session = session;
    }

    /**
     * Retrieves the data source type for an Access Point by calling the S3 Control API.
     * <p>
     * The data source type indicates what backs the Access Point:
     * <ul>
     *   <li>{@code S3} - Standard S3 bucket</li>
     *   <li>{@code FSX_ONTAP} - FSx for NetApp ONTAP file system</li>
     *   <li>{@code FSX_OPENZFS} - FSx for OpenZFS file system</li>
     * </ul>
     *
     * @param accessPointName The name of the Access Point (not the alias)
     * @param accountId       The AWS account ID that owns the Access Point
     * @param region          The AWS region where the Access Point is located
     * @return The data source type string
     * @throws BackgroundException If the API call fails
     */
    public String getDataSourceType(final String accessPointName, final String accountId, final String region) throws BackgroundException {
        log.debug("Getting data source type for Access Point {} in account {} region {}", accessPointName, accountId, region);
        try {
            final S3ControlClient client = createClient(region);
            final GetAccessPointResponse response = client.getAccessPoint(GetAccessPointRequest.builder()
                    .name(accessPointName)
                    .accountId(accountId)
                    .build());
            
            // The dataSourceType field indicates what backs the Access Point
            final String dataSourceType = response.dataSourceType();
            log.debug("Access Point {} has data source type: {}", accessPointName, dataSourceType);
            
            if(dataSourceType == null || dataSourceType.isEmpty()) {
                return DATA_SOURCE_S3;
            }
            return dataSourceType;
        }
        catch(S3ControlException e) {
            log.warn("Failed to get Access Point data source type: {}", e.getMessage());
            throw mapS3ControlException("Cannot read container configuration", e);
        }
    }

    /**
     * Maps an S3ControlException to a BackgroundException.
     * <p>
     * This method handles the mapping of AWS SDK v2 S3 Control exceptions to
     * Cyberduck's exception hierarchy since S3ExceptionMappingService only
     * handles jets3t ServiceException.
     *
     * @param message The error message prefix
     * @param e       The S3ControlException to map
     * @return A BackgroundException representing the error
     */
    private BackgroundException mapS3ControlException(final String message, final S3ControlException e) {
        final String detail = String.format("%s. %s", message, e.getMessage());
        final int statusCode = e.statusCode();
        switch(statusCode) {
            case 403:
                return new AccessDeniedException(detail, e);
            case 404:
                return new NotfoundException(detail, e);
            default:
                return new InteroperabilityException(detail, e);
        }
    }

    /**
     * Retrieves the data source type for an Access Point using the hostname.
     * <p>
     * This method extracts the Access Point name, account ID, and region from the hostname
     * and calls the S3 Control API to get the data source type.
     * <p>
     * Note: This only works for standard Access Point hostnames that contain the account ID.
     * For alias hostnames, use {@link #getDataSourceTypeFromAlias(String)} instead.
     *
     * @param hostname The Access Point hostname
     * @return The data source type string, or null if the hostname is not a valid Access Point hostname
     * @throws BackgroundException If the API call fails
     */
    public String getDataSourceType(final String hostname) throws BackgroundException {
        if(!S3AccessPointHostnameParser.isAccessPointHostname(hostname)) {
            return null;
        }
        
        // For alias hostnames, we can detect FSx from the -ext-s3alias suffix
        if(S3AccessPointHostnameParser.isAccessPointAlias(hostname)) {
            return getDataSourceTypeFromAlias(hostname);
        }
        
        // For standard hostnames, we need to call the API
        final String accessPointName = S3AccessPointHostnameParser.extractAccessPointName(hostname);
        final String accountId = S3AccessPointHostnameParser.extractAccountId(hostname);
        final String region = S3AccessPointHostnameParser.extractRegion(hostname);
        
        if(accessPointName == null || accountId == null || region == null) {
            log.warn("Could not extract Access Point details from hostname: {}", hostname);
            return null;
        }
        
        return getDataSourceType(accessPointName, accountId, region);
    }

    /**
     * Determines the data source type from an Access Point alias hostname.
     * <p>
     * FSx-backed Access Points use the {@code -ext-s3alias} suffix, while standard
     * S3 bucket-backed Access Points use the {@code -s3alias} suffix.
     * <p>
     * Note: This method cannot distinguish between FSX_ONTAP and FSX_OPENZFS from
     * the alias alone. It returns FSX_ONTAP as the default for FSx-backed Access Points.
     * For accurate detection, use the API-based method with the Access Point name.
     *
     * @param hostname The Access Point alias hostname
     * @return The data source type string
     */
    public String getDataSourceTypeFromAlias(final String hostname) {
        if(S3AccessPointHostnameParser.isFsxBackedAccessPoint(hostname)) {
            // Cannot distinguish between FSX_ONTAP and FSX_OPENZFS from alias alone
            // Default to FSX_ONTAP as it's more common
            log.debug("Detected FSx-backed Access Point from alias hostname: {}", hostname);
            return DATA_SOURCE_FSX_ONTAP;
        }
        return DATA_SOURCE_S3;
    }

    private S3ControlClient createClient(final String region) throws BackgroundException {
        final String endpoint = String.format("https://s3-control.%s.amazonaws.com", region);
        return S3ControlClient.builder()
                .region(Region.of(region))
                .endpointOverride(URI.create(endpoint))
                .credentialsProvider(toCredentialsProvider(session.getAuthentication().get()))
                .build();
    }

    /**
     * Converts Cyberduck credentials to AWS SDK v2 credentials provider.
     */
    private static AwsCredentialsProvider toCredentialsProvider(final Credentials credentials) {
        if(credentials.isAnonymousLogin()) {
            return StaticCredentialsProvider.create(AwsBasicCredentials.create("", ""));
        }
        if(credentials.isTokenAuthentication()) {
            if(credentials.getTokens().getSessionToken() != null && !credentials.getTokens().getSessionToken().isEmpty()) {
                return StaticCredentialsProvider.create(AwsSessionCredentials.create(
                        credentials.getTokens().getAccessKeyId(),
                        credentials.getTokens().getSecretAccessKey(),
                        credentials.getTokens().getSessionToken()));
            }
            return StaticCredentialsProvider.create(AwsBasicCredentials.create(
                    credentials.getTokens().getAccessKeyId(),
                    credentials.getTokens().getSecretAccessKey()));
        }
        return StaticCredentialsProvider.create(AwsBasicCredentials.create(
                credentials.getUsername(),
                credentials.getPassword()));
    }
}
