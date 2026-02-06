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
import ch.cyberduck.core.DisabledCancelCallback;
import ch.cyberduck.core.DisabledHostKeyCallback;
import ch.cyberduck.core.DisabledLoginCallback;
import ch.cyberduck.core.DisabledTranscriptListener;
import ch.cyberduck.core.Host;
import ch.cyberduck.core.Profile;
import ch.cyberduck.core.ProtocolFactory;
import ch.cyberduck.core.http.HttpConnectionPoolBuilder;
import ch.cyberduck.core.proxy.DisabledProxyFinder;
import ch.cyberduck.core.serializer.impl.dd.ProfilePlistReader;
import ch.cyberduck.core.ssl.DefaultX509KeyManager;
import ch.cyberduck.core.ssl.DefaultX509TrustManager;
import ch.cyberduck.core.ssl.DisabledX509TrustManager;
import ch.cyberduck.core.ssl.ThreadLocalHostnameDelegatingTrustManager;

import org.apache.http.client.methods.HttpUriRequest;
import org.junit.Test;

import java.util.Collections;
import java.util.HashSet;

import static org.junit.Assert.*;

/**
 * Unit tests for {@link RequestEntityRestStorageService} Access Point hostname handling.
 * These tests verify that setupConnection() correctly handles Access Point hostnames
 * without prepending bucket names.
 * 
 * **Validates: Requirements 2.1, 2.2, 2.3, 2.4, 7.2**
 */
public class RequestEntityRestStorageServiceAccessPointTest {

    /**
     * Test that Access Point hostname is used directly without modification.
     * The bucket name should NOT be prepended to the hostname for Access Point connections.
     * 
     * **Validates: Requirements 2.1, 2.2, 2.4**
     */
    @Test
    public void testSetupConnectionAccessPointHostnameUsedDirectly() throws Exception {
        final ProtocolFactory factory = new ProtocolFactory(new HashSet<>(Collections.singleton(new S3Protocol())));
        final Profile profile = new ProfilePlistReader(factory).read(
                this.getClass().getResourceAsStream("/S3 (HTTPS).cyberduckprofile"));
        // Create a host with an Access Point hostname
        final String accessPointHostname = "my-access-point-123456789012.s3-accesspoint.us-west-2.amazonaws.com";
        final Host host = new Host(profile, accessPointHostname, new Credentials("anonymous"));
        final S3Session accessPointSession = new S3Session(host, new DefaultX509TrustManager(), new DefaultX509KeyManager());
        accessPointSession.open(new DisabledProxyFinder(), new DisabledHostKeyCallback(), new DisabledLoginCallback(), new DisabledCancelCallback());
        
        final RequestEntityRestStorageService service = new RequestEntityRestStorageService(accessPointSession, new HttpConnectionPoolBuilder(host,
                new ThreadLocalHostnameDelegatingTrustManager(new DisabledX509TrustManager(), host.getHostname()),
                new DefaultX509KeyManager(), new DisabledProxyFinder()).build(new DisabledProxyFinder(), new DisabledTranscriptListener(), new DisabledLoginCallback()));
        
        final String objectKey = "test-object.txt";
        // When using an Access Point hostname, the hostname should be used directly
        // The bucket name should NOT be prepended
        final HttpUriRequest request = service.setupConnection("GET", "some-bucket", objectKey, Collections.emptyMap());
        
        // Verify the hostname is the Access Point hostname (not modified with bucket name)
        assertTrue("Access Point hostname should be used directly without bucket name prepending",
                request.getURI().toString().startsWith("https://" + accessPointHostname));
        // Verify the bucket name is NOT prepended to the hostname
        assertFalse("Bucket name should NOT be prepended to Access Point hostname",
                request.getURI().toString().contains("some-bucket." + accessPointHostname));
        // Verify the URL structure is correct
        assertEquals("https://my-access-point-123456789012.s3-accesspoint.us-west-2.amazonaws.com:443/test-object.txt",
                request.getURI().toString());
        
        accessPointSession.close();
    }

    /**
     * Test that bucket name is not prepended for Access Point connections.
     * This verifies the URL structure is correct for Access Point requests.
     * 
     * **Validates: Requirements 2.1, 2.2**
     */
    @Test
    public void testSetupConnectionAccessPointNoBucketPrepending() throws Exception {
        final ProtocolFactory factory = new ProtocolFactory(new HashSet<>(Collections.singleton(new S3Protocol())));
        final Profile profile = new ProfilePlistReader(factory).read(
                this.getClass().getResourceAsStream("/S3 (HTTPS).cyberduckprofile"));
        // Create a host with an Access Point hostname
        final String accessPointHostname = "test-ap-123456789012.s3-accesspoint.eu-central-1.amazonaws.com";
        final Host host = new Host(profile, accessPointHostname, new Credentials("anonymous"));
        final S3Session accessPointSession = new S3Session(host, new DefaultX509TrustManager(), new DefaultX509KeyManager());
        accessPointSession.open(new DisabledProxyFinder(), new DisabledHostKeyCallback(), new DisabledLoginCallback(), new DisabledCancelCallback());
        
        final RequestEntityRestStorageService service = new RequestEntityRestStorageService(accessPointSession, new HttpConnectionPoolBuilder(host,
                new ThreadLocalHostnameDelegatingTrustManager(new DisabledX509TrustManager(), host.getHostname()),
                new DefaultX509KeyManager(), new DisabledProxyFinder()).build(new DisabledProxyFinder(), new DisabledTranscriptListener(), new DisabledLoginCallback()));
        
        final String objectKey = "test-folder/test-object.txt";
        // Pass a bucket name - it should be ignored for Access Point connections
        final HttpUriRequest request = service.setupConnection("GET", "my-bucket", objectKey, Collections.emptyMap());
        
        // The URL should be: https://{access-point-hostname}:443/{object-key}
        // NOT: https://my-bucket.{access-point-hostname}:443/{object-key}
        final String expectedUrl = String.format("https://%s:443/%s", accessPointHostname, "test-folder/test-object.txt");
        assertEquals("Access Point URL should not have bucket name prepended", expectedUrl, request.getURI().toString());
        
        accessPointSession.close();
    }

    /**
     * Test that existing bucket hostname behavior is unchanged (backward compatibility).
     * For standard bucket hostnames, the bucket name should still be prepended.
     * 
     * **Validates: Requirements 2.3, 7.2**
     */
    @Test
    public void testSetupConnectionBucketHostnameBackwardCompatibility() throws Exception {
        final ProtocolFactory factory = new ProtocolFactory(new HashSet<>(Collections.singleton(new S3Protocol())));
        final Profile profile = new ProfilePlistReader(factory).read(
                this.getClass().getResourceAsStream("/S3 (HTTPS).cyberduckprofile"));
        // Create a host with a standard S3 hostname (not an Access Point)
        final Host host = new Host(profile, "s3.amazonaws.com", new Credentials("anonymous"));
        final S3Session session = new S3Session(host, new DefaultX509TrustManager(), new DefaultX509KeyManager());
        session.open(new DisabledProxyFinder(), new DisabledHostKeyCallback(), new DisabledLoginCallback(), new DisabledCancelCallback());
        
        final RequestEntityRestStorageService service = new RequestEntityRestStorageService(session, new HttpConnectionPoolBuilder(host,
                new ThreadLocalHostnameDelegatingTrustManager(new DisabledX509TrustManager(), host.getHostname()),
                new DefaultX509KeyManager(), new DisabledProxyFinder()).build(new DisabledProxyFinder(), new DisabledTranscriptListener(), new DisabledLoginCallback()));
        service.getRegionEndpointCache().clear();
        
        final String objectKey = "test-object.txt";
        // For standard bucket connections, the bucket name should be prepended to the hostname
        // Using location parameter to skip region lookup
        final HttpUriRequest request = service.setupConnection("GET", "my-test-bucket", objectKey, Collections.singletonMap("location", ""));
        
        // Verify the bucket name IS prepended for standard bucket connections
        assertTrue("Bucket name should be prepended for standard bucket hostname",
                request.getURI().toString().contains("my-test-bucket.s3.amazonaws.com"));
        
        session.close();
    }

    /**
     * Test Access Point alias hostname is used directly without modification.
     * 
     * **Validates: Requirements 2.1, 2.2, 2.4**
     */
    @Test
    public void testSetupConnectionAccessPointAliasHostname() throws Exception {
        final ProtocolFactory factory = new ProtocolFactory(new HashSet<>(Collections.singleton(new S3Protocol())));
        final Profile profile = new ProfilePlistReader(factory).read(
                this.getClass().getResourceAsStream("/S3 (HTTPS).cyberduckprofile"));
        // Create a host with an Access Point alias hostname
        final String accessPointAliasHostname = "myalias-s3alias.s3.us-west-2.amazonaws.com";
        final Host host = new Host(profile, accessPointAliasHostname, new Credentials("anonymous"));
        final S3Session accessPointSession = new S3Session(host, new DefaultX509TrustManager(), new DefaultX509KeyManager());
        accessPointSession.open(new DisabledProxyFinder(), new DisabledHostKeyCallback(), new DisabledLoginCallback(), new DisabledCancelCallback());
        
        final RequestEntityRestStorageService service = new RequestEntityRestStorageService(accessPointSession, new HttpConnectionPoolBuilder(host,
                new ThreadLocalHostnameDelegatingTrustManager(new DisabledX509TrustManager(), host.getHostname()),
                new DefaultX509KeyManager(), new DisabledProxyFinder()).build(new DisabledProxyFinder(), new DisabledTranscriptListener(), new DisabledLoginCallback()));
        
        final String objectKey = "document.pdf";
        final HttpUriRequest request = service.setupConnection("GET", "ignored-bucket", objectKey, Collections.emptyMap());
        
        // Verify the Access Point alias hostname is used directly
        assertTrue("Access Point alias hostname should be used directly",
                request.getURI().toString().startsWith("https://" + accessPointAliasHostname));
        // Verify bucket name is NOT prepended
        assertFalse("Bucket name should NOT be prepended to Access Point alias hostname",
                request.getURI().toString().contains("ignored-bucket." + accessPointAliasHostname));
        // Verify the URL structure is correct
        assertEquals("https://myalias-s3alias.s3.us-west-2.amazonaws.com:443/document.pdf",
                request.getURI().toString());
        
        accessPointSession.close();
    }

    /**
     * Test Access Point dualstack hostname is used directly without modification.
     * 
     * **Validates: Requirements 2.1, 2.2, 2.4**
     */
    @Test
    public void testSetupConnectionAccessPointDualstackHostname() throws Exception {
        final ProtocolFactory factory = new ProtocolFactory(new HashSet<>(Collections.singleton(new S3Protocol())));
        final Profile profile = new ProfilePlistReader(factory).read(
                this.getClass().getResourceAsStream("/S3 (HTTPS).cyberduckprofile"));
        // Create a host with an Access Point dualstack hostname
        final String accessPointHostname = "my-ap-123456789012.s3-accesspoint.dualstack.eu-west-1.amazonaws.com";
        final Host host = new Host(profile, accessPointHostname, new Credentials("anonymous"));
        final S3Session accessPointSession = new S3Session(host, new DefaultX509TrustManager(), new DefaultX509KeyManager());
        accessPointSession.open(new DisabledProxyFinder(), new DisabledHostKeyCallback(), new DisabledLoginCallback(), new DisabledCancelCallback());
        
        final RequestEntityRestStorageService service = new RequestEntityRestStorageService(accessPointSession, new HttpConnectionPoolBuilder(host,
                new ThreadLocalHostnameDelegatingTrustManager(new DisabledX509TrustManager(), host.getHostname()),
                new DefaultX509KeyManager(), new DisabledProxyFinder()).build(new DisabledProxyFinder(), new DisabledTranscriptListener(), new DisabledLoginCallback()));
        
        final String objectKey = "data/file.json";
        final HttpUriRequest request = service.setupConnection("PUT", "any-bucket", objectKey, Collections.emptyMap());
        
        // Verify the Access Point dualstack hostname is used directly
        assertEquals("https://my-ap-123456789012.s3-accesspoint.dualstack.eu-west-1.amazonaws.com:443/data/file.json",
                request.getURI().toString());
        
        accessPointSession.close();
    }

    /**
     * Test findAccessPointInHostname returns Access Point name for Access Point hostname.
     */
    @Test
    public void testFindAccessPointInHostname() {
        final Host host = new Host(new S3Protocol(), "my-access-point-123456789012.s3-accesspoint.us-west-2.amazonaws.com");
        assertEquals("my-access-point", RequestEntityRestStorageService.findAccessPointInHostname(host));
    }

    /**
     * Test findAccessPointInHostname returns null for standard bucket hostname.
     */
    @Test
    public void testFindAccessPointInHostnameStandardBucket() {
        final Host host = new Host(new S3Protocol(), "mybucket.s3.us-west-2.amazonaws.com");
        assertNull(RequestEntityRestStorageService.findAccessPointInHostname(host));
    }

    /**
     * Test findAccessPointInHostname returns null for null host.
     */
    @Test
    public void testFindAccessPointInHostnameNullHost() {
        assertNull(RequestEntityRestStorageService.findAccessPointInHostname(null));
    }

    /**
     * Test findBucketInHostname returns null for Access Point hostname.
     * Access Point hostnames should not be treated as bucket hostnames.
     */
    @Test
    public void testFindBucketInHostnameAccessPoint() {
        final ProtocolFactory factory = new ProtocolFactory(new HashSet<>(Collections.singleton(new S3Protocol())));
        try {
            final Profile profile = new ProfilePlistReader(factory).read(
                    this.getClass().getResourceAsStream("/S3 (HTTPS).cyberduckprofile"));
            final Host host = new Host(profile, "my-access-point-123456789012.s3-accesspoint.us-west-2.amazonaws.com");
            // Access Point hostnames should not return a bucket name
            assertNull(RequestEntityRestStorageService.findBucketInHostname(host));
        }
        catch(Exception e) {
            fail("Should not throw exception: " + e.getMessage());
        }
    }
}
