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

import org.junit.Test;

import static org.junit.Assert.*;

/**
 * Unit tests for {@link S3AccessPointHostnameParser}.
 */
public class S3AccessPointHostnameParserTest {

    // ==================== Tests for isAccessPointHostname() ====================

    @Test
    public void testIsAccessPointHostnameStandard() {
        assertTrue(S3AccessPointHostnameParser.isAccessPointHostname(
            "my-access-point-123456789012.s3-accesspoint.us-west-2.amazonaws.com"));
    }

    @Test
    public void testIsAccessPointHostnameDualstack() {
        assertTrue(S3AccessPointHostnameParser.isAccessPointHostname(
            "my-access-point-123456789012.s3-accesspoint.dualstack.us-west-2.amazonaws.com"));
    }

    @Test
    public void testIsAccessPointHostnameChina() {
        assertTrue(S3AccessPointHostnameParser.isAccessPointHostname(
            "my-access-point-123456789012.s3-accesspoint.cn-north-1.amazonaws.com.cn"));
    }

    @Test
    public void testIsAccessPointHostnameAlias() {
        assertTrue(S3AccessPointHostnameParser.isAccessPointHostname(
            "myalias-s3alias.s3.us-west-2.amazonaws.com"));
    }

    @Test
    public void testIsAccessPointHostnameBucketHostname() {
        assertFalse(S3AccessPointHostnameParser.isAccessPointHostname(
            "mybucket.s3.us-west-2.amazonaws.com"));
    }

    @Test
    public void testIsAccessPointHostnameDefaultS3() {
        assertFalse(S3AccessPointHostnameParser.isAccessPointHostname(
            "s3.amazonaws.com"));
    }

    // ==================== Tests for extractRegion() ====================

    @Test
    public void testExtractRegionStandard() {
        assertEquals("us-west-2", S3AccessPointHostnameParser.extractRegion(
            "my-access-point-123456789012.s3-accesspoint.us-west-2.amazonaws.com"));
    }

    @Test
    public void testExtractRegionDualstack() {
        assertEquals("eu-west-1", S3AccessPointHostnameParser.extractRegion(
            "my-access-point-123456789012.s3-accesspoint.dualstack.eu-west-1.amazonaws.com"));
    }

    @Test
    public void testExtractRegionChina() {
        assertEquals("cn-north-1", S3AccessPointHostnameParser.extractRegion(
            "my-access-point-123456789012.s3-accesspoint.cn-north-1.amazonaws.com.cn"));
    }

    @Test
    public void testExtractRegionAlias() {
        assertEquals("ap-southeast-1", S3AccessPointHostnameParser.extractRegion(
            "myalias-s3alias.s3.ap-southeast-1.amazonaws.com"));
    }

    @Test
    public void testExtractRegionInvalidHostname() {
        assertNull(S3AccessPointHostnameParser.extractRegion(
            "mybucket.s3.us-west-2.amazonaws.com"));
    }

    // ==================== Tests for extractAccountId() ====================

    @Test
    public void testExtractAccountIdStandard() {
        assertEquals("123456789012", S3AccessPointHostnameParser.extractAccountId(
            "my-access-point-123456789012.s3-accesspoint.us-west-2.amazonaws.com"));
    }

    @Test
    public void testExtractAccountIdAliasReturnsNull() {
        assertNull(S3AccessPointHostnameParser.extractAccountId(
            "myalias-s3alias.s3.us-west-2.amazonaws.com"));
    }

    @Test
    public void testExtractAccountIdInvalidHostname() {
        assertNull(S3AccessPointHostnameParser.extractAccountId(
            "mybucket.s3.us-west-2.amazonaws.com"));
    }

    // ==================== Tests for helper methods ====================

    @Test
    public void testIsDualstackTrue() {
        assertTrue(S3AccessPointHostnameParser.isDualstack(
            "my-access-point-123456789012.s3-accesspoint.dualstack.us-west-2.amazonaws.com"));
    }

    @Test
    public void testIsDualstackFalse() {
        assertFalse(S3AccessPointHostnameParser.isDualstack(
            "my-access-point-123456789012.s3-accesspoint.us-west-2.amazonaws.com"));
    }

    @Test
    public void testIsChinaRegionTrue() {
        assertTrue(S3AccessPointHostnameParser.isChinaRegion(
            "my-access-point-123456789012.s3-accesspoint.cn-north-1.amazonaws.com.cn"));
    }

    @Test
    public void testIsChinaRegionFalse() {
        assertFalse(S3AccessPointHostnameParser.isChinaRegion(
            "my-access-point-123456789012.s3-accesspoint.us-west-2.amazonaws.com"));
    }

    @Test
    public void testIsAccessPointAliasTrue() {
        assertTrue(S3AccessPointHostnameParser.isAccessPointAlias(
            "myalias-s3alias.s3.us-west-2.amazonaws.com"));
    }

    @Test
    public void testIsAccessPointAliasFalse() {
        assertFalse(S3AccessPointHostnameParser.isAccessPointAlias(
            "my-access-point-123456789012.s3-accesspoint.us-west-2.amazonaws.com"));
    }

    // ==================== Tests for real-world Access Point hostnames ====================

    @Test
    public void testIsAccessPointHostnameRealWorld() {
        // Real Access Point hostname with hyphenated name
        assertTrue(S3AccessPointHostnameParser.isAccessPointHostname(
            "s3-perf-test-target-523468671115.s3-accesspoint.us-east-1.amazonaws.com"));
    }

    @Test
    public void testIsAccessPointHostnameRealWorldAlias() {
        // Real Access Point alias hostname with -ext-s3alias suffix
        assertTrue(S3AccessPointHostnameParser.isAccessPointHostname(
            "s3-perf-test-tar-tbri4yoedmhzac7hh4h87ejuqe6dnuse1b-ext-s3alias.s3.us-east-1.amazonaws.com"));
    }

    @Test
    public void testExtractRegionRealWorld() {
        assertEquals("us-east-1", S3AccessPointHostnameParser.extractRegion(
            "s3-perf-test-target-523468671115.s3-accesspoint.us-east-1.amazonaws.com"));
    }

    @Test
    public void testExtractRegionRealWorldAlias() {
        assertEquals("us-east-1", S3AccessPointHostnameParser.extractRegion(
            "s3-perf-test-tar-tbri4yoedmhzac7hh4h87ejuqe6dnuse1b-ext-s3alias.s3.us-east-1.amazonaws.com"));
    }

    @Test
    public void testExtractAccountIdRealWorld() {
        assertEquals("523468671115", S3AccessPointHostnameParser.extractAccountId(
            "s3-perf-test-target-523468671115.s3-accesspoint.us-east-1.amazonaws.com"));
    }

    @Test
    public void testExtractAccessPointNameRealWorld() {
        assertEquals("s3-perf-test-target", S3AccessPointHostnameParser.extractAccessPointName(
            "s3-perf-test-target-523468671115.s3-accesspoint.us-east-1.amazonaws.com"));
    }
}
