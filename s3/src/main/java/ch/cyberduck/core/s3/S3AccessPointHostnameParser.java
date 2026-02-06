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

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Utility class for parsing and validating S3 Access Point hostnames.
 * <p>
 * Supports the following hostname formats:
 * <ul>
 *   <li>Standard: {name}-{account-id}.s3-accesspoint.{region}.amazonaws.com</li>
 *   <li>Dualstack: {name}-{account-id}.s3-accesspoint.dualstack.{region}.amazonaws.com</li>
 *   <li>China: {name}-{account-id}.s3-accesspoint.{region}.amazonaws.com.cn</li>
 *   <li>Alias: {alias}-s3alias.s3.{region}.amazonaws.com</li>
 * </ul>
 */
public final class S3AccessPointHostnameParser {

    /**
     * Pattern for standard Access Point hostnames.
     * Groups: 1=name-accountid combined, 2=dualstack (optional), 3=region, 4=.cn suffix (optional)
     * <p>
     * Access Point name rules:
     * - 3-50 characters
     * - Must start and end with alphanumeric
     * - Can contain hyphens
     * - Must be lowercase
     * <p>
     * The combined name-accountid portion ends with a 12-digit account ID.
     */
    private static final Pattern ACCESS_POINT_PATTERN = Pattern.compile(
            "^([a-z0-9][a-z0-9-]*[a-z0-9]-[0-9]{12})\\.s3-accesspoint(\\.dualstack)?\\.([a-z0-9-]+)\\.amazonaws\\.com(\\.cn)?$"
    );

    /**
     * Pattern to extract name and account ID from the combined portion.
     * Groups: 1=name, 2=account-id
     */
    private static final Pattern NAME_ACCOUNT_PATTERN = Pattern.compile(
            "^(.+)-([0-9]{12})$"
    );

    /**
     * Pattern for Access Point alias hostnames.
     * Groups: 1=alias (ends with -s3alias or similar alias suffix), 2=region, 3=.cn suffix (optional)
     * Note: AWS alias format can include additional suffixes like -ext-s3alias
     */
    private static final Pattern ACCESS_POINT_ALIAS_PATTERN = Pattern.compile(
            "^([a-z0-9][a-z0-9-]*s3alias)\\.s3\\.([a-z0-9-]+)\\.amazonaws\\.com(\\.cn)?$"
    );

    private S3AccessPointHostnameParser() {
        // Utility class - prevent instantiation
    }

    /**
     * Determines if the hostname is an S3 Access Point hostname.
     *
     * @param hostname The hostname to check
     * @return true if the hostname matches any Access Point pattern
     */
    public static boolean isAccessPointHostname(final String hostname) {
        if(hostname == null) {
            return false;
        }
        return ACCESS_POINT_PATTERN.matcher(hostname).matches()
                || ACCESS_POINT_ALIAS_PATTERN.matcher(hostname).matches();
    }

    /**
     * Extracts the region from an Access Point hostname.
     *
     * @param hostname The Access Point hostname
     * @return The region identifier, or null if not a valid Access Point hostname
     */
    public static String extractRegion(final String hostname) {
        if(hostname == null) {
            return null;
        }
        Matcher matcher = ACCESS_POINT_PATTERN.matcher(hostname);
        if(matcher.matches()) {
            return matcher.group(3); // Region is now group 3
        }
        matcher = ACCESS_POINT_ALIAS_PATTERN.matcher(hostname);
        if(matcher.matches()) {
            return matcher.group(2);
        }
        return null;
    }

    /**
     * Extracts the Access Point name from the hostname.
     *
     * @param hostname The Access Point hostname
     * @return The Access Point name, or null if not a valid Access Point hostname
     */
    public static String extractAccessPointName(final String hostname) {
        if(hostname == null) {
            return null;
        }
        Matcher matcher = ACCESS_POINT_PATTERN.matcher(hostname);
        if(matcher.matches()) {
            // Group 1 is name-accountid combined, extract just the name
            String combined = matcher.group(1);
            Matcher nameMatcher = NAME_ACCOUNT_PATTERN.matcher(combined);
            if(nameMatcher.matches()) {
                return nameMatcher.group(1);
            }
            return combined;
        }
        matcher = ACCESS_POINT_ALIAS_PATTERN.matcher(hostname);
        if(matcher.matches()) {
            return matcher.group(1);
        }
        return null;
    }

    /**
     * Extracts the AWS account ID from the hostname.
     *
     * @param hostname The Access Point hostname
     * @return The 12-digit account ID, or null if not valid or is an alias
     */
    public static String extractAccountId(final String hostname) {
        if(hostname == null) {
            return null;
        }
        Matcher matcher = ACCESS_POINT_PATTERN.matcher(hostname);
        if(matcher.matches()) {
            // Group 1 is name-accountid combined, extract just the account ID
            String combined = matcher.group(1);
            Matcher nameMatcher = NAME_ACCOUNT_PATTERN.matcher(combined);
            if(nameMatcher.matches()) {
                return nameMatcher.group(2);
            }
        }
        // Alias hostnames don't contain account ID
        return null;
    }

    /**
     * Determines if the hostname uses dualstack (IPv6) addressing.
     *
     * @param hostname The Access Point hostname
     * @return true if dualstack is enabled
     */
    public static boolean isDualstack(final String hostname) {
        if(hostname == null) {
            return false;
        }
        return hostname.contains(".dualstack.");
    }

    /**
     * Determines if the hostname is for China regions.
     *
     * @param hostname The Access Point hostname
     * @return true if the hostname ends with .amazonaws.com.cn
     */
    public static boolean isChinaRegion(final String hostname) {
        if(hostname == null) {
            return false;
        }
        return hostname.endsWith(".amazonaws.com.cn");
    }

    /**
     * Determines if the hostname is an Access Point alias.
     *
     * @param hostname The hostname to check
     * @return true if the hostname matches the alias pattern
     */
    public static boolean isAccessPointAlias(final String hostname) {
        if(hostname == null) {
            return false;
        }
        return ACCESS_POINT_ALIAS_PATTERN.matcher(hostname).matches();
    }

    /**
     * Determines if the hostname is an FSx-backed Access Point alias.
     * <p>
     * FSx-backed Access Points (FSx for NetApp ONTAP and FSx for OpenZFS) use
     * the {@code -ext-s3alias} suffix in their alias hostname, while standard
     * S3 bucket-backed Access Points use the {@code -s3alias} suffix.
     *
     * @param hostname The hostname to check
     * @return true if the hostname matches the FSx-backed Access Point alias pattern
     */
    public static boolean isFsxBackedAccessPoint(final String hostname) {
        if(hostname == null) {
            return false;
        }
        // FSx-backed Access Points have -ext-s3alias suffix
        // Standard S3 bucket-backed Access Points have -s3alias suffix (without -ext-)
        return ACCESS_POINT_ALIAS_PATTERN.matcher(hostname).matches()
                && hostname.contains("-ext-s3alias");
    }
}
