=== Hard Guard Security – Malware Scanner, 2FA & Login Protection ===
Contributors: buzbuz
Donate link: https://www.paypal.com/donate?hosted_button_id=PWTVTARRF9Q2A
Tags: security, malware scanner, vulnerability scanner, login security, two-factor authentication
Requires at least: 7.0
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 1.18.14.42
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Free WordPress security plugin with malware scanner, vulnerability scanner, 2FA, brute force & login protection, audit log and hardening.

== Description ==

Hard Guard Security is a free WordPress security plugin with malware scanning, vulnerability scanning, two-factor authentication (2FA), brute force login protection, audit logs, file integrity monitoring, security hardening, and database malware scanning.

The plugin does not lock features behind payment, require a license key, or send telemetry, scan results, or website files to its author. A voluntary PayPal donation link appears only on Hard Guard Security screens and in the plugin row.

https://www.youtube.com/watch?v=CKiPjClNP9A

= Login Security & Brute Force Protection =

* Progressive login lockouts by IP address, username, or both.
* IPv4 and IPv6 whitelist, blacklist, CIDR, and hardened trusted-proxy client-IP resolution with explicit header selection.
* Optional custom login URL with safety checks, rollback, emergency recovery, and 404 blocking for unauthenticated wp-admin pages.

= Two-Factor Authentication (2FA) =

* Email-code and RFC 6238 TOTP two-factor authentication.
* Per-user methods, role policies, setup grace periods, recovery codes, and administrator reset.
* Application Password policies, inventory, revocation, inactivity cleanup, and security alerts.

= Audit Log & Live Traffic =

* Searchable Audit Log with severity, category, action, result, retention, alert rules, CSV/JSON export, redaction, and Multisite aggregation.
* Read-only Active Sessions view loaded only when opened, plus on-demand Live Traffic that runs only while an administrator is watching the tab and keeps no traffic history.

= Malware Scanner & Vulnerability Scanner =

* Quick and Full malware scans performed locally with scan history, SHA-256 ignore rules, quarantine, and restoration.
* Live severity counters for open file findings, with clickable filters for Critical, High, Suspicious, Low and Informational results.
* Manual Custom Scan for any combination of Plugins, Themes, Uploads, wp-admin, wp-content and wp-includes, with recursive Full Scan file detection. wp-content includes eligible must-use plugins and other content files. External/symlink directories and vulnerability checks are not included. Database malware scanning is optional.
* Optional read-only Database Malware Scanner for manual Quick/Full/Custom scans with separate SQL findings, context-aware behavioural heuristics, and SC-family persistence indicators in options/database triggers.
* Full and Automatic scans include a separate Vulnerabilities & updates stage for WordPress Core, plugins, and themes.
* Known-vulnerability matching is performed locally against a signed Hard Guard threat-intelligence database; plugin/theme inventory and scan results are not sent to Hard Guard.
* Outdated components are identified separately from known vulnerabilities using WordPress' existing local update cache, without Hard Guard forcing an additional inventory request.
* WordPress Core integrity checks using official WordPress.org checksums.
* WordPress.org plugin file integrity verification using exact-version official checksum manifests, including multiple valid checksums per file.
* Tools > File Repair: manually preview and restore eligible modified or missing Core and WordPress.org plugin files, with a verified exact-version checksum and one local rollback backup.
* File-permission diagnostics and checks for unexpected executable files.

= Antispam & Country Blocking =

* Local antispam for native comments, WooCommerce reviews using the comment system, native registration, WooCommerce My Account registration, and WooCommerce lost-password requests.
* Optional Math CAPTCHA for protected interactive forms with Off, Always, and Only for suspicious visitors modes.
* Separate per-IP rate limiting for WooCommerce lost-password requests; WooCommerce checkout and Store API registration are not intercepted.
* Optional country allow/block rules using country.is, with IP/CIDR recovery exceptions and fail-open handling.

= SSL Security & WordPress Hardening =

* SSL certificate, HTTPS redirect, mixed-content, and live security-header diagnostics.
* HSTS, upgrade-insecure-requests, MIME-sniffing, Referrer-Policy, frame protection, Permissions-Policy, and X-Powered-By controls.
* XML-RPC, REST user listing, author enumeration, user sitemap, directory indexing, sensitive-file, uploads PHP, and file-editor hardening.
* Read-only Admin username check under Settings > Data hiding warns when an administrator account still uses the common default login `admin`; the check never changes user accounts.
* Daily Server Rules Integrity + Auto-Heal for Hard Guard-managed .htaccess blocks, with safety-check rollback.
* Upload Directory Shield adds a second managed .htaccess layer directly in WordPress uploads on Apache/LiteSpeed.
* Suspicious .htaccess detection identifies dangerous PHP/CGI execution directives during daily checks and manual malware scans.
* Dedicated SMTP settings used only for Hard Guard Security messages.
* Settings export/import and optional complete data cleanup during uninstall.
* Personal-data exporter and eraser integration under WordPress Tools.
* The administration interface follows each user’s WordPress dashboard language. Translations are supplied through WordPress.org language packs when available and are not bundled in the plugin ZIP.

Important: Hard Guard Security reduces selected risks but cannot guarantee that a website is secure or malware-free. Keep verified backups, install updates, use secure hosting, and test high-risk changes on a staging site.

== Installation ==

1. Upload the `hard-guard-security` directory to `/wp-content/plugins/`, or install the ZIP from Plugins > Add New > Upload Plugin.
2. Activate Hard Guard Security. On Multisite it may be activated per site or network-wide.
3. Open Hard Guard Security > Settings and review login protection, trusted proxies, notifications, GeoIP, and mail delivery.
4. Configure your own method under Hard Guard Security > 2FA and save recovery codes outside WordPress.
5. Run File Integrity, File Permissions, and Quick Scan before changing or quarantining files.
6. Test custom login URLs, redirects, server rules, country policies, and email delivery before relying on them.
7. Create a complete backup before enabling high-risk hardening options.

== External services ==

Hard Guard Security operates primarily on the local site. The following connections occur only when the related feature is enabled or manually run.

= country.is IP-to-country API =

When GeoIP or Antispam country rules require a lookup, the visitor IP is sent to `https://api.country.is/{ip}`. Country results are cached for 24 hours, failures for 10 minutes, and unknown countries fail open.

Service: https://country.is/
Terms of use / usage conditions and rate limits: https://country.is/
Privacy / request logging information: https://country.is/
Source and self-hosting information: https://github.com/lineofflight/country

= Cloudflare Turnstile =

Turnstile is optional and disabled by default. When enabled, the browser loads JavaScript from Cloudflare and the plugin sends the challenge token, client IP address, configured secret, and verification metadata to Cloudflare Siteverify.

Service documentation: https://developers.cloudflare.com/turnstile/
Privacy addendum: https://www.cloudflare.com/turnstile-privacy-policy/
Cloudflare privacy policy: https://www.cloudflare.com/privacypolicy/

= WordPress.org checksum services =

When an administrator runs the WordPress Core integrity check, the plugin requests official checksum data for the installed WordPress version and locale. When an administrator runs Plugins file integrity, the plugin requests the official checksum manifest for each eligible installed plugin by plugin slug and exact installed version from `https://downloads.wordpress.org/plugin-checksums/<slug>/<version>.json`. Hard Guard uses a neutral `Hard-Guard-Security/<version>` User-Agent for plugin checksum requests. Website file contents, file hashes, user data, and the site URL are not intentionally sent in these requests; comparison is performed locally. As with any HTTPS request, WordPress.org can observe normal connection metadata such as the requesting server/proxy IP address and request time.

Plugins that declare a non-WordPress.org update source are not queried. A missing manifest is reported as Unverified rather than unsafe.

File Repair is administrator-initiated. It requests the exact Core version, locale and file path from api.wordpress.org and core.svn.wordpress.org, or the exact plugin slug, version and file path from downloads.wordpress.org and plugins.svn.wordpress.org. Only official file identifiers are requested; local file contents and hashes are not sent. If SVN fails, File Repair may download the corresponding official plugin ZIP or standard Core release ZIP from downloads.wordpress.org (up to 64 MiB, requires PHP ZipArchive). Only the exact requested file is read; archives are not extracted. The downloaded file must match the official checksum for the installed version and locale. The previous local file (up to 1 MiB) is retained as a non-autoloaded, base64-encoded database option until the administrator undoes the repair or discards the backup. The backup may contain sensitive or malicious content. File Repair requires direct writable filesystem access and appropriate update capabilities; themes, nonstandard plugin directories, missing parent directories, and unsupported sources are not repairable.

WordPress.org privacy policy: https://wordpress.org/about/privacy/
Core checksum reference: https://developer.wordpress.org/reference/functions/get_core_checksums/
Plugin checksum verification guidance: https://developer.wordpress.org/news/2024/09/website-security-checks-wp-cli-for-site-owners-and-administrators/


= Hard Guard vulnerability intelligence database =

Vulnerability Monitoring can use a signed compressed database downloaded from the Hard Guard website. Automatic database downloads are disabled by default and start only after an administrator explicitly enables automatic updates; an administrator can also request a one-time manual refresh. The request uses a neutral `Hard-Guard-Security/<version>` User-Agent and does not include the website URL, installed plugin/theme inventory, installed versions, scan results, file paths, or file contents. Matching against installed software is performed locally. The server hosting the feed can still receive normal connection metadata such as the requesting IP address and request time.

Default feed: https://cve.wp-hard-guard.ma7.eu/vulnerabilities-v1.json.gz
Detached signature: https://cve.wp-hard-guard.ma7.eu/vulnerabilities-v1.sig.txt

Data sent and when: only a normal HTTPS GET is made when automatic database updates run or an administrator requests a manual refresh. No site URL, software inventory, installed versions, scan results, file paths, or file contents are added to the request. As with ordinary web hosting, the feed server can receive connection metadata such as the requesting IP address, request time, requested URL, HTTP headers, and the Hard-Guard-Security User-Agent. The downloaded database is public security data and matching is performed locally.

Service endpoint: https://cve.wp-hard-guard.ma7.eu/vulnerabilities-v1.json.gz
Service privacy information: https://github.com/endriu7777/WP-Hard-Guard#privacy-conscious-operation
Service implementation/source project: https://github.com/endriu7777/WP-Hard-Guard

The Hard Guard database is built from public vulnerability sources and retains source attribution. The 1.13.0 feed format supports CVE Program / CVE List V5, optional NIST NVD enrichment, GitHub Advisory Database (CC BY 4.0), and CISA Known Exploited Vulnerabilities (CC0). Ambiguous WordPress component mappings should be reviewed before publication rather than guessed. The ZIP does not bundle a vulnerability database. Known-vulnerability coverage becomes active after an administrator enables automatic database updates or requests a manual refresh and a valid signed production feed is downloaded. Hard Guard clearly warns when production coverage is unavailable and never treats a missing database as a clean result.

= PayPal donations =

After an administrator clicks Donate, the browser submits the hosted-button identifier to PayPal in a new tab. No PayPal scripts, images, or tracking pixels load before the click. PayPal processes the visit and payment under its own terms.

PayPal privacy statement: https://www.paypal.com/privacy
PayPal user agreement: https://www.paypal.com/legalhub/paypal/useragreement-full

= Administrator-configured SMTP server =

When custom SMTP is enabled, Hard Guard Security connects to the configured server to deliver alerts and email 2FA codes. The provider receives message content and delivery metadata under its own terms.

= The administrator's own website =

SSL certificate checks, live security-header scans, mixed-content front-end scans, redirect tests, and server-rule safety checks make HTTP or TLS requests only to the current website configured in WordPress. These requests are initiated by an administrator or by a safety check connected to a setting change.

== Privacy ==

Hard Guard Security stores security data locally. Depending on enabled modules, this can include IP addresses, usernames, login results, event times, administrative actions, request paths without query strings, antispam incident details, file paths, checksums, database table/record identifiers, matched scanner rules, and short escaped excerpts. Database content is inspected only when an administrator explicitly enables Database Malware Scanner for a manual scan and is not uploaded to Hard Guard.

Known password, token, nonce, cookie, authorization, and API-key fields are redacted before Audit Log storage. Plaintext Application Passwords and their hashes are not written to Hard Guard Security logs. TOTP secrets and SMTP passwords are encrypted when Sodium or OpenSSL is available; recovery codes are stored as one-way hashes.

Active Sessions reads existing WordPress login-session metadata only when an authorized administrator opens that tab. Live Traffic is temporary and on-demand: while the tab is open, short browser heartbeats can contain the resolved IP address, logged-in WordPress identity when applicable, current page path, user agent, and last-seen time. This temporary state is not added to Audit Log history. Visitors expire from the display after 75 seconds; expired non-autoloaded database rows are removed during monitoring and scheduled cleanup (physical removal can be delayed if WP-Cron is not running). Sensitive query parameters are redacted.

Retention controls are available for Audit Log, Antispam, scanner history, and other records. WordPress privacy-policy suggestions are added under Settings > Privacy. Personal-data export and erasure callbacks are registered under Tools > Export Personal Data and Tools > Erase Personal Data. Erasure removes user-specific plugin metadata and matching antispam and lockout records, while matching Audit Log events are anonymized so non-personal security metadata can be retained.

Quarantined files remain on the server until restored, manually deleted, or removed during uninstall when complete cleanup is enabled. Scanner file contents and Database Malware Scanner content are not uploaded to an external malware-scanning service. Vulnerability matching also remains local: Hard Guard downloads a signed public database but does not upload installed plugin/theme inventory, versions, scan results, file names, or file contents.

== Frequently Asked Questions ==

= How is the Hard Guard Security interface language selected? =

Hard Guard Security follows the language selected by WordPress for the current user. The plugin does not include compiled translation files in its ZIP. When a translation is available for the plugin on WordPress.org and the corresponding WordPress language is installed, WordPress loads the language pack automatically. Global security emails use the site language, while user-specific 2FA messages use the recipient's WordPress language.

= Is Hard Guard Security completely free? =

Yes. All included features are available without payment, a license key, a trial period, or a quota. Donations are voluntary and do not unlock functionality.

= Does the plugin send telemetry to its author? =

No. It does not send telemetry, usage statistics, settings, scan results, or personal data to the plugin author.


= How does Vulnerability Monitoring protect privacy? =

Full and Automatic scans compare locally installed WordPress Core, plugin, and theme versions against a signed threat-intelligence database downloaded by Hard Guard. The same signed feed can include a complete WordPress.org version index, so outdated checks are performed locally without sending the site's installed inventory. For components not covered by that index, Hard Guard may use WordPress' existing local update cache; it does not force a new inventory request during the scan.

= Is an outdated plugin automatically vulnerable? =

No. Hard Guard reports `Outdated` separately from `Vulnerable`. Outdated means WordPress already knows a newer version is available; Vulnerable means the installed version matches a known affected range in the current Hard Guard threat-intelligence database.

= How does Database Malware Scanner work? =

Database Malware Scanner is an optional checkbox for manual scans and is read-only. Quick Scan inspects `wp_options`; Full Scan additionally inspects `wp_posts.post_content` and `wp_postmeta.meta_value` in bounded batches. It combines high-signal behavioural rules with storage context, safe decoding of explicitly encoded payloads, SC-family option/transient and gzip+Base64 persistence indicators, plus best-effort review of database triggers on WordPress user tables. Database findings are displayed separately from file findings. It does not modify SQL records.

= Does the malware scanner delete files automatically? =

No. It reports findings for administrator review. Quarantine and restoration require an authorized administrator action and password confirmation.

= Can the scanner guarantee that a site is clean? =

No. It is a diagnostic tool based on selected patterns, structures, checksums, and heuristics. A professional investigation may still be required.

= How do I disable a feature after losing access? =

Use the documented recovery constants in `wp-config.php`, including `WPGUARD_DISABLE_LOGIN_HIDING`, `WPGUARD_DISABLE_2FA`, `WPGUARD_DISABLE_GEOIP`, and `WPGUARD_DISABLE_SSL_REDIRECT`. Keep a backup and an independent server-access method.

= Does GeoIP block visitors if country.is is unavailable? =

No. Unknown countries fail open. Add a trusted recovery IP or CIDR before enabling a country policy.

= Does uninstall remove all data? =

Only when "Delete all Hard Guard Security data during uninstall" is enabled. Managed server rules and scheduled tasks are removed operationally even when database data is retained.

= Can I hide or replace the donation URL? =

Yes. Define `WPGUARD_DONATE_URL`, use the `wpguard_donate_url` filter, or return an empty string to hide donation links.

== Changelog ==
= 1.18.14.42 =
* Malware Scanner: Behavioural Heuristics Engine 3.3.8 – Webshell Detection & Performance Update. Add contextual review of interactive PHP shells, suspicious file managers, packed eval arguments and legacy executable replacements. Inspect legacy short-tag candidates statically even when short tags are disabled. Reduce redundant regex backtracking on long masked PHP literals. Preserve existing scan coverage and reporting. Findings are static review indicators; legitimate administration tools may require review. No new dependencies or database schema changes. Stop running scans before updating and test on staging.

= 1.18.14.41 =
* Malware Scanner: Behavioural Heuristics Engine 3.3.7 – Advanced Obfuscation Detection Update. Detect nested decoder execution and normalize short hexadecimal-escaped PHP identifiers without executing scanned code. Extend risky upload detection to numeric fields and correlate obfuscated global references with unsafe upload and network or log-suppression operations. Preserve previous rules, scan coverage and reporting. Static analysis is limited and does not guarantee detection of all obfuscated code. No new dependencies.

= 1.18.14.40 =
* Malware Scanner: Behavioural Heuristics Engine 3.3.6 – Legacy Webshell Detection Update. Correlate request-variable imports with variable system-command execution and interactive form fields or directory navigation. Add a conservative defacement review indicator for matching HTML title and metadata. Preserve upload detection, scan coverage and reporting. Static indicators do not establish authorization or complete data flow. No new dependencies.

= 1.18.14.39 =
* Malware Scanner: Behavioural Heuristics Engine 3.3.5 – Malicious File Upload Detection. Detect direct native filesystem writes from an uploaded temporary file to its client-supplied filename; escalate when executable code also emits a shell-upload success message. Ignore comments, quoted examples and ordinary WordPress upload API calls for this rule. Findings are static review indicators, not proof of missing authorization or complete upload-flow analysis. No new dependencies or scan status changes.

= 1.18.14.38 =
* Malware Scanner: Large File Message Clarity Update. Clarify successful memory-efficient windowed analysis of all bytes and verified integrity while retaining the note that some whole-file context checks may be limited. No changes to detection rules, scan status logic or Behavioural Heuristics Engine 3.3.4.

= 1.18.14.37 =
* Malware Scanner: Scan Status & Reporting Clarity Update. Completed with large files identifies successful verified all-byte windowed analysis without other coverage failures. Actual missing, partial or unverified content still reports Completed with limitations; unfinished stages remain Incomplete. Windowed analysis does not guarantee whole-file context.
* Separate large-file and actual-limitation details and paginated paths. Preserve metadata-only and legacy history reporting. Behavioural Heuristics Engine 3.3.4 unchanged; no additional file reads, new tables or external dependencies.

= 1.18.14.36 =
* Malware Scanner: Coverage Reporting Precision Update (Behavioural Heuristics Engine 3.3.4 unchanged). Distinguish all-byte windowed analysis, partial/skipped/unverified content, metadata-only, missing and unreadable files. Retain conservative completion status and all existing detection rules.
* Show paginated metadata-only file paths from saved scan queues. Exclusions are reported separately from queue totals. Older history is not rewritten; legacy limited entries remain explicitly labelled if evidence is insufficient. No new database tables or schema changes.

= 1.18.14.35 =
* Malware Scanner: Behavioural Heuristics Engine 3.3.4 – Anti-Evasion & Large File Protection. Resume eligible large text files across scan steps using bounded overlapping windows. Preserve limited coverage status even when all bytes were examined; PHP lexical and whole-file context remain approximate. No raw source is retained in checkpoints.
* Verify analysed segments and calculate SHA-256 in a separate bounded streaming pass; changed files, memory exhaustion and safety budgets remain visible. Unexamined executable content requires manual review. Binary containers still require whole-file analysis.
* Show paginated paths of all limited file queue entries, in addition to bounded size and byte details. No new tables, external APIs or dependencies. Stop any running scan before updating; run a fresh scan on staging.

= 1.18.14.34 =
* Malware Scanner: Behavioural Heuristics Engine 3.3.3 – Scan Coverage Update. Distinguish Completed with limitations (file coverage) from Incomplete (unfinished or failed coverage stages). New scans record root-relative limitation examples, sizes, bytes examined, status totals and database coverage. Older history is retained.
* Eligible large text files receive bounded overlapping static-analysis windows (up to 16 MiB per file, subject to memory and time limits). Partial analysis does not replace whole-file context; binary containers still require whole-file analysis. The full-file size setting remains unchanged. No new database tables or remote services.
* Apply the existing file exclusion policy before counting size limitations; retain safety checks for media that cannot be verified for exclusion. Report failed file reads and queue accounting.

= 1.18.14.33 =
* Malware Scanner: Behavioural Heuristics Engine 3.3.2. Ambiguous short PHP markers in structurally verified PNG, GIF, JPEG and static WebP raster payload are no longer reported on their own. PNG chunk CRC and container boundaries are checked; metadata, trailing data, malformed/unsupported containers and executable-looking PHP markers retain review.
* Bounded static analysis only; no image decoding, external API or new dependencies. Existing scan results are not rewritten. Test on staging before release.

= 1.18.14.32 =
* Malware Scanner: Behavioural Heuristics Engine 3.3.1 stability update. Database progress now advances past intentionally excluded rows; failed content reads retry twice before marking the affected area incomplete.
* Database batches adapt to PHP memory headroom. Partial records, size limits and failed areas are reported; no change to the default file-size limit.
* Credential-like excerpts are conservatively hidden in both scanners. Raster image analysis distinguishes ambiguous binary short PHP markers from executable-looking fragments while retaining checks for metadata and appended content.

= 1.18.14.31 =
* Malware Scanner: Behavioural Heuristics Engine 3.3 refines JavaScript navigation review by requiring a bounded relationship between decoding and navigation, and associates security-setting concealment with an explicit selector. Ordinary URL handling and unrelated UI operations are not sufficient evidence.
* Static analysis remains bounded and does not execute scanned code. No new API, external signature database, telemetry or required PHP extension. Test on staging before deployment.

= 1.18.14.30 =
* Malware Scanner: Behavioural Heuristics Engine 3.2 adds bounded JavaScript alias-chain analysis, contextual payment-field and deceptive-verification review, shared with the database scanner. Findings are indicators for review, not proof of malware.
* Bounded PHP sibling-loader correlation, restricted to local files and selected custom scan scope; active plugin entries can be correlated with high-scoring file findings from the same scan. Adds narrow historical WP-VCD and SC path indicators.
* No external signature feed, new API, telemetry or database tables. Test release: validate in a staging WordPress installation before deployment.

= 1.18.14.29 =
* Malware Scanner: Behavioural Heuristics Engine 3.1 adds contextual review of decoded script metadata and visitor-gated script insertion, shared by file and database scans. Inspired by public Sign1 research; not a family-complete signature.
* Adds bounded static detection of retrieved PHP responses reaching eval through simple assignments, and contextual review of decryption, remote retrieval and dynamic evaluation. Related evidence is grouped to avoid inflated scores.
* No scanned code is executed, no payload is retrieved, and no external malware database, API, telemetry or new PHP extension is added. Review findings manually; test on staging before release.

= 1.18.14.28 =
* Malware Scanner: Behavioural Heuristics Engine 3.0 shares static JavaScript and HTML analysis across file and database scans. Adds decoded script insertion, contextual form/transport review, and hidden markup detection based on actual element relationships.
* Reduces warnings from escaped educational examples, ordinary dynamic analytics scripts, unrelated visible links and disabled PHP automatic-loader directives. Adds bounded PHP alias-chain analysis and groups overlapping risk evidence.
* Database Scanner: overlapping 512 KiB windows, up to 2 MiB per record; reports records exceeding the byte limit. Structured analysis and HTML/JS parsing remain bounded approximations; findings require manual review.
* No new tables, external signature database, API, or PHP extension. Static analysis only. Test on staging before production deployment.

= 1.18.14.27 =
* Live Traffic: 30-second heartbeats with small jitter, 15-second admin polling, 75-second online window, no overlapping requests, and bounded retry backoff on HTTP 429/network failures. Monitoring remains on-demand with a 40-second lease.
* Live Traffic limits remain atomic (30 per IP bucket and 300 per site per 10 seconds). Existing counters use one conditional UPDATE per limit; new or denied counters may require an additional INSERT IGNORE. Authentication and other security counters are unchanged.
* Independent, non-autoloaded, lease-scoped visitor rows replace the shared transient, avoiding lost updates between different visitors. The newest 250 active records are displayed. Expired records are removed during polling and WP-Cron cleanup; physical deletion can be delayed if cron is unavailable. Deactivation and uninstall clear temporary visitor data.
* Compatible with WordPress persistent object caches for the monitor lease; counters and visitor rows deliberately bypass caches to retain atomic database writes. No new tables, changes to malware signatures or changes to 2FA policy. Test on staging with real MySQL/MariaDB, page caches and concurrent visitors.

= 1.18.14.26 =
* Authentication hardening: require interactive browser 2FA for protected accounts; refuse password logins through unsupported AJAX, REST, XML-RPC and non-POST contexts. Local WP-CLI remains trusted. Existing sessions are not revoked automatically. Application Passwords are denied for protected accounts; review API integrations before updating.
* Database-backed fixed-window limits for account/IP buckets, challenge creation, verification, email and administrative reauthentication. Serialized per-account challenge and setup operations using database advisory locks, conditional recovery/TOTP metadata updates and single active challenge. Database locks require a compatible MySQL/MariaDB connection; failures block protected operations. Old challenges and pending enrollments need to be restarted.
* Challenge tokens use a short-lived HttpOnly SameSite cookie rather than URL parameters, with Secure on HTTPS. Challenge state is bound to password, email, factor revision and policy. Require the current password for global 2FA policy, Application Password policy and JSON settings import; stricter POST checks on administrative mutations.
* Network activation: main-site policy applies across the network; enrolled accounts remain protected and legacy enabled subsite role requirements remain additional restrictions. Main-site super administrators manage the policy. Review network policy and role settings before rollout.
* SSL certificate diagnostics resolve and validate public IP addresses and connect directly to an approved IP with the original TLS peer name; private/unresolved targets are refused. Live Traffic uses atomic database-backed fixed-window counters. Repair and quarantine operations share an advisory lock and additional identity checks; external filesystem writers are not locked by this mechanism.
* No new database tables or malware signature changes. New non-autoloaded rate options are cleaned by the existing daily cleanup and uninstall. Test on staging with the real database, login integrations and Multisite before production deployment.

= 1.18.14.25 =
* Security hardening: File Repair requires the current administrator password for repair, undo and discard, with a temporary per-user attempt limit. Failed operations are recorded in Audit Log without passwords. Additional parent/target checks before atomic replacement.
* Quarantine requires the corresponding update capabilities, main-site super administrator on Multisite, direct filesystem access and WordPress file modification policy. POST and nonce required in Scanner AJAX; password attempts limited.
* New quarantine files require a private owner-only directory outside known public roots (0700 directory, 0600 file). No public uploads fallback. If unavailable, configure WPGUARD_QUARANTINE_DIR with the host. Legacy public or insecure quarantine locations are not migrated or automatically restored; review existing files with hosting tools. Hosting HTTP aliases cannot be verified from PHP.
* Quarantine and restore verify SHA-256, canonical paths, file identity, ownership and permissions for new records; refuse links and overwrites. Exclusive bounded copies (100 MiB maximum), verified before original removal. Restore copies are non-atomic; retain backups and use a maintenance window. Additional uninstall path checks.
* Live Traffic: bounded best-effort rate limiter (30 requests per IP hash bucket and 300 total per 10 seconds), strict POST and bounded input. Shared transient counters are not atomic under concurrent requests; use hosting/WAF limits for stronger protection.
* No malware signature or database schema changes.

= 1.18.14.24 =
* Tools > File Repair: attempts to preserve the original UID/GID on the staged replacement, without changing ownership of the target. Refuses mismatched metadata by default and reports target/staged UID, GID and modes.
* Optional per-operation Compatibility Repair Mode for existing-file repair and undo when atomic replacement cannot preserve ownership. Non-atomic, advisory-locked in-place write with verified backup, identity/metadata checks, SHA-256 verification and best-effort rollback. Use a full backup and maintenance window. Hosting permissions and WordPress file modification policy still apply.
* Failed repair clears its pending backup only if the original file contents and identity/metadata (or original absence) are verified unchanged. Existing pending backups remain manual. No scanner or schema changes.

= 1.18.14.23 =
* Tools > File Repair: tries the exact localized Core release ZIP before the standard release ZIP; every candidate must match the official checksum for the installed version and locale.
* Displays repair results inline, verifies the current file against the pending backup and replacement SHA-256, and adds a button to refresh the appropriate integrity report. Historical reports are not silently edited.
* Adds an explicit owner/group mismatch diagnostic. Existing repair permissions, rollback and checksum safeguards remain unchanged.

= 1.18.14.22 =
* Tools > File Repair: adds official exact-version ZIP fallback when SVN downloads fail or do not match the official checksum. Reads only the requested entry (including .htaccess), without extracting archives; requires PHP ZipArchive for the fallback. Core fallback uses the standard release ZIP and still requires the installed locale checksum. Package limit 64 MiB, individual file limit 1 MiB.
* Follows at most two HTTPS redirects to approved WordPress.org hosts, reports HTTP status, transport and ZIP errors, checks local writability before downloads and displays the verified source in the preview.
* Restores missing files using atomic hard links where supported, otherwise exclusive creation without overwriting existing files. Exclusive creation is not atomic; existing-file replacement remains staged and atomic. Retains rollback backup and post-write SHA-256 verification. Respects file modification policies and administrator confirmation.
* Adds .htaccess repair warning and backup recovery guidance. No scanner, database schema or minimum PHP version changes.

= 1.18.14.21 =
* Scanner: opt-in Scan Exclusions for Quick, Full, Custom and automatic file scans; exact directory names or root-relative paths and supported non-code extensions. Defaults disabled with no excluded directories.
* Protected code/config extensions and core root directories cannot be excluded by these respective filters. Supported image/PDF exclusions require matching header and bounded content check. Excluded directory contents can contain undetected threats.
* Per-scan exclusion snapshot and counters in progress and historical results. Database, File Integrity, Server Rules Guard and vulnerability checks remain independent. No schema change.

= 1.18.14.20 =
* Scanner: Custom Scan now supports the optional Also scan the database checkbox. Scans the selected directories first, then wp_options, wp_posts, wp_postmeta and available persistence metadata under the same scan ID.
* Custom Scan history and reports identify the combined scope. All scan checkboxes start unchecked; Custom Scan still requires at least one directory. Standalone Database Scan and Quick/Full behavior remain unchanged.
* No changes to malware detection rules, database schema or minimum PHP version.

= 1.18.14.19 =
* Scanner: Custom Scan starts with all directory options unchecked. Only explicitly selected directories are scanned; an empty selection is rejected. Starting a different scan mode clears the unused Custom Scan selection.
* No changes to detection rules, database schema or minimum PHP version.

= 1.18.14.18 =
* Scanner: suppresses the sole php_in_uploads finding for index.php files whose complete contents match known harmless empty, Silence is golden, or WPForms 404 directory placeholders.
* Full content scanning and all other findings remain enabled; no directory allowlists or filename-only exclusions. Modified or unrecognized PHP files retain existing detection rules.
* No database schema or minimum PHP version changes.

= 1.18.14.17 =
* Scanner: Custom Scan adds wp-admin, wp-content and wp-includes as independently selectable recursive directory scopes, combinable with Plugins, Themes and Uploads.
* Uses the configured WordPress content directory, includes eligible must-use plugins and other content files when wp-content is selected, and avoids duplicate traversal of overlapping selected roots.
* Keeps existing path restrictions, file limits, malware rules, legacy scan labels, and database schema. No new PHP requirements.

= 1.18.14.16 =
* Malware Scanner: Behavioural Heuristics Engine 2.1 detects request-controlled HTTP(S) downloads written directly to executable PHP files, including split URL literals.
* Detects nested dynamic decoder aliases passed to eval() using bounded static literal and string-offset resolution. Scanned code and payloads are never executed or decoded.
* Malware Scanner and Server Rules Guard detect broad script denial followed by a suspicious allowlist of named PHP files, including in the WordPress root. Existing server-rules settings and scan limits remain in effect.
* Adds localizable finding labels. No database schema or minimum PHP version changes.

= 1.18.14.15 =
* Tools: plugin integrity and File Repair share validated single or multiple official SHA-256 and MD5 checksums. Any matching digest of the preferred algorithm is accepted; SHA-256 mismatches never fall back to MD5.
* Modified root readme.txt documentation is informational only after a bounded content check finds no suspicious indicators. Unreadable, oversized or suspicious documents remain warnings; executable file severity is unchanged.
* File Repair refuses missing or invalid checksums, mismatching downloaded originals and files already matching an official alternative. No changes to minimum PHP or database schema.

= 1.18.14.14 =
* Scanner: Custom Scan now supports Uploads, alone or in any combination with Plugins and Themes. The configured uploads directory is used; the existing path restrictions, limits and heuristics remain in effect.
* Tools: adds manual File Repair for eligible modified or missing WordPress Core and WordPress.org plugin files from existing integrity reports. Verifies exact-version official checksums over HTTPS before preview and again before atomic replacement.
* Adds a local rollback backup, explicit confirmation, Undo Repair, backup discard and Audit Log events. Supports one file up to 1 MiB at a time; themes, unsupported sources, symlinks and external directories are not repaired.
* No database schema changes or new PHP requirements.

= 1.18.14.12 =
* Scanner: adds an Other file findings summary card and clickable Critical, High, Suspicious, Low and Informational counters with distinct severity colors.
* Live counters use exact open file findings by severity (including separate Low and Informational counts) for all scan modes. Severity links filter open results for the corresponding scan; the total file findings count still includes all statuses. Historical results retain their own counts.
* No changes to malware detection rules, database schema or minimum PHP version.

= 1.18.14.11 =
* Scanner: adds manual Custom Scan with selectable Plugins, Themes, or both, including inactive components. Uses Full Scan file selection and existing malware heuristics only within the selected directories.
* Stores the selected scope in scan history, JSON reports and notifications. No database malware scan or vulnerability check is run in Custom Scan. Existing scan modes and scheduled scans are unchanged.
* Refuses unavailable or external selected directory roots and does not follow symlinks. No database schema changes or new PHP requirements.

= 1.18.14.10 =
* Scanner: recognizes the exact comment-only retired Really Simple Security advanced-headers.php placeholder as informational, including after plugin removal.
* Retains full content analysis and original scores for unrecognized or modified executable files. No change to PHP requirements or database schema.

= 1.18.14.9 =
* Scanner: recognizes the documented Sucuri multiline datastore metadata format and validates its JSON records after full content analysis.
* Preserves location findings for unrecognized data, additional threat indicators, and unknown executable files. No change to Really Simple Security detection or PHP requirements.

= 1.18.14.8 =
* Scanner: context-aware informational findings for recognized Sucuri protected data files and static Really Simple Security header configuration, only after content and installed plugin checks.
* Retains original location scores if the file is unreadable, outside scan limits, unrecognized, or has additional scanner indicators. No directory or filename exclusions; all existing content heuristics remain enabled.
* No database schema changes or new PHP requirements.

= 1.18.14.7 =
* Behavioural Heuristics Engine 2.0: offset-preserving PHP token analysis, bounded multi-match correlation and limited request-to-execution data-flow checks.
* Adds static JavaScript heuristics for decoded execution, obfuscated navigation and form collection/transport in scripts and inline script blocks.
* Reduces false positives from quoted PHP examples and ordinary shared-memory usage; avoids Critical scores from weak indicators alone.
* Extends Full Scan discovery to JavaScript, HTML, additional PHP extensions and selected extensionless/backup/data files within existing limits. No archive extraction or execution of scanned content.
* Local-only scanning; no external malware feed, new schema or PHP version requirement. Local build, not upstream release.

= 1.18.14.6 =
* Removes the obsolete SSL setting for sending X-XSS-Protection: 0, including PHP header emission and generated Apache/Nginx examples.
* Retires the stored option on upgrade and excludes it from settings reads and writes. Security Headers Scan continues to accept absent/zero values and warn about non-zero or conflicting values.
* Does not modify manually configured server or CDN headers. No database schema changes. Local build, not upstream release.

= 1.18.14.5 =
* Adds an opt-in email alert for administrator assignments made directly in the database, checked by WP-Cron. Local build, not upstream release.

= 1.18.14.4 =
* New Settings email alert for administrator account creation or granting administrator privileges to existing users.
* Uses the existing recipients and mail transport, and works even when Audit Log is disabled. De-duplicates creation/role-grant callbacks in one request.
* Includes prior standalone Database Scan and anonymous wp-admin blocking fixes. Local patch, not an official upstream release.

= 1.18.14.3 =
* Packaging correction: removed an accidentally bundled second, outdated plugin source tree from assets/ to prevent incorrect activation links during ZIP installation. No scanner or login logic changes from 1.18.14.2.

= 1.18.14.2 =
* Added a standalone read-only Database Scan that scans wp_options, wp_posts and wp_postmeta without indexing or analysing filesystem files.
* Keeps Quick/Full Scan and their optional database checkbox. Full results, history, progress reporting and JSON export work for the new mode.
* Local custom patch on top of 1.18.14.1; includes wp-admin anonymous 404 option. Not an official upstream release.

= 1.18.14.1 =
* Local custom patch: optional 404 response for anonymous wp-admin page requests, avoiding redirects that reveal the configured custom login path.
* Leaves signed-in admin access, public admin-ajax/admin-post and WordPress script/style endpoints working.
* Activates the new block only after the existing five-minute custom login URL safety test; imported settings never enable it automatically.

= 1.18.14 =
* Maintenance release based on the repaired 1.18.12 package, without new scanning features or database schema changes.
* Keeps the existing activation protections and recognises a reactivation of 1.18.14 as a maintenance update.
* Locally prepared build, not an official upstream release.

= 1.18.12 =
* Maintenance hotfix: skip redundant full database upgrades when moving from a complete 1.18.11 installation (no schema changes).
* Local maintenance build based on the corrected 1.18.11 v2 package; not an official upstream release.
* Includes the previously missing behavioural heuristics class and the relative PHP loader detection fix.
* Updated the plugin version and stable tag to 1.18.12 without adding new scanning features.

= 1.18.11 =
* Added non-executing WordPress-specific persistence heuristics for stealth administrators, repeated backdoor deployment, secret REST management routes, hidden include loaders, and Wordfence tampering.
* Every completed malware scan now checks default administrator registration and broad Wordfence scan exclusions even when the optional database content scan is disabled.
* Detects dangerous uploads/.htaccess directives during normal file scanning even when the optional 24-hour .htaccess monitor is switched off; new installations enable that monitor by default.
* Recognises multi-file PHP persistence manifests stored in WordPress options, with no deserialization of unknown database content.
* Correlates local random-name PHP loaders with malicious sibling files, without executing them.

= 1.18.10 =
* Database scanner: generic `sc_*` option names without additional suspicious indicators are now reported as Low (score 10), not High.
* Exact, previously observed SC persistence option names and content-based malware detections retain their existing severity.
* The database findings summary now displays Low findings alongside higher severities.

= 1.18.9 =
* Malware Scanner: added a Suspicious-level heuristic for WordPress plugins that hide their own entry from the installed Plugins list using the `all_plugins` filter and `plugin_basename( __FILE__ )`.
* Malware Scanner: added a Critical-level heuristic for obfuscated inline JavaScript loaders combining large numeric arrays, XOR character decoding, Base64 (`atob()`), and dynamic execution (`new Function()`).
* The JavaScript detection inspects inline script blocks emitted by PHP and avoids matching inert examples in PHP comments or string literals, reducing false positives.
* Both new rules identify suspicious behavior without relying on a specific malicious plugin filename or file hash.

= 1.18.8 =
* Added Tools > Plugins file integrity directly below File Integrity.
* Verifies installed WordPress.org plugins against official exact-version checksum manifests from downloads.wordpress.org/plugin-checksums/.
* Uses SHA-256 when published, with MD5 only as a compatibility fallback, and compares all hashes locally without uploading plugin files.
* Reports modified, missing, added, and symbolic-link files; executable PHP-like additions or changes are Critical and other file differences are Warning.
* Shows per-plugin verification status and totals for matching, changed, Unverified, and errored plugins.
* Premium, custom, non-WordPress.org, renamed, or versions without a published manifest are reported as Unverified rather than infected.
* Plugin checksum requests use a neutral Hard-Guard-Security/<version> User-Agent and send only the requested plugin slug/version in the URL; the readme external-services disclosure was updated accordingly.

= 1.18.7 =
* Malware Scanner now removes PHP comments from persistence/signature analysis before assigning executable-code severity, preventing documentation and code examples from becoming High/Critical findings.
* PHP comment stripping preserves line breaks and byte offsets so real executable matches still point to the correct source location.
* High-confidence malware-like patterns found only inside PHP comments are classified as Informational (score 5) instead of Low, Suspicious, High, or Critical.
* Executable versions of the same patterns remain fully detected at their existing severity; no path, uploads, hidden-file, .htaccess, or server-configuration protections were weakened.

= 1.18.6 =
* File Permissions Scan now records every checked item, including Good results, instead of listing only selected healthy paths and problem findings.
* Permission results are ordered by severity: Critical first, then Warning, then Good; paths within the same severity are sorted naturally.
* Raised the dedicated File Permissions safety scan ceiling from 30,000 to 100,000 checked items while keeping the stricter malware/integrity result limits unchanged.
* Added pagination to the File Permissions report (200 rows per page) so large complete reports do not overload the WordPress admin screen.
* Replaced the generic file/result truncation notice for File Permissions with a precise message that appears only if the dedicated 100,000-item scan ceiling is reached.

= 1.18.5 =
* Added a read-only Admin username check under Settings > Data hiding. It detects an administrator account using the common default login `admin` and recommends a unique username without changing the account automatically.
* Improved compatibility with third-party plugins that return `null` or another non-string value through the WordPress `admin_footer_text` filter. Hard Guard Security now normalizes such values before rendering its own footer, preventing a PHP TypeError.
* The footer change is defensive only: it preserves the incoming footer on non-Hard Guard screens and does not change any security, authentication, scanner, or firewall setting.

= 1.18.4 =
* Fixed a Database Scanner false positive where standard WordPress oEmbed markup was rated High because WordPress intentionally hides the embed iframe before JavaScript sizes it.
* Only the native WordPress oEmbed pattern is exempt from the hidden-external-iframe rule; unrelated hidden iframes remain fully detected.

= 1.18.3 =
* Added a Suspicious finding for unknown PHP-like files placed directly in wp-content, while expected WordPress drop-ins and common cache configuration files are exempt from this location-only heuristic.
* Added a High finding for hidden dot-prefixed PHP-like files inside mu-plugins. Normal must-use plugin PHP files remain allowed by location.
* Location exemptions never skip content analysis; legitimate drop-in paths are still scanned for malware signatures.

= 1.18.2 =
* Fixed malware-scanner self-detection of the SC auto-prepend signature in Hard Guard Security's own signature definitions.
* The SC marker is now assembled at runtime, so the scanner still detects the real contiguous marker in other files and database records without embedding that same IOC literally in its own scannable source.

= 1.18.1 =
* Added automatic scanner-engine state migration during updates.
* Unfinished legacy scans are closed cleanly and the temporary scan-file queue is reset without deleting settings, completed findings, quarantine records, or ignored hashes.
* Scanner schema migration retries automatically if the database cannot complete the reset on the first request.



= 1.18.0 =
* Rebuilt the malware-scanner startup path as a local-only incremental engine; manual scans no longer call the WordPress checksum API before local file scanning begins.
* Removed the remote Core checksum/allowlist dependency from malware scanning. Core integrity remains available separately in Tools > File Integrity.
* File discovery is now bounded by directory-entry count and resumes large directories across multiple AJAX requests instead of processing an entire large directory in one request.
* Locally discovered scan candidates are queued with bulk INSERTs instead of per-file SELECT + INSERT queries, reducing shared-hosting timeouts and database load.
* Core-directory files are content-scanned locally without being classified as unexpected merely because a remote filename manifest is unavailable.
* Legacy in-progress checksum stages are migrated directly into local discovery without contacting an external service.

= 1.17.7 =
* Harden scanner AJAX parsing against warnings/HTML surrounding otherwise valid WordPress JSON responses.
* Start scanner response buffering during plugin bootstrap so output emitted before the AJAX handler can be discarded.
* Batch WordPress core allowlist inserts to avoid thousands of SQL queries in the 2% checksum stage on shared hosting.
* Retry/recover scanner status instead of freezing after a single lost step response.

= 1.17.6 =
* Made scanner step/status AJAX responses resilient to PHP notices, warnings, and stray output that would otherwise corrupt JSON while the scan itself continues.
* Scanner UI now recovers from a single lost/invalid step response by re-reading the active scan status and continuing automatically instead of stopping at a stale percentage.
* Unexpected AJAX output is discarded from the browser response and, when WP_DEBUG_LOG is enabled, recorded in the PHP debug log for diagnosis.

= 1.17.5 =
* Added SC detection for the hidden `wp-content/.anything` directory observed on an infected site, including an alert even when the directory is empty.
* Added generic detection for executable PHP-like files inside any hidden dot-prefixed directory directly under `wp-content`, so randomized hidden directory names remain detectable.
* Hidden-directory findings are informational scan objects and are not offered to bulk quarantine; contained suspicious files remain individually actionable.

= 1.17.4 =
* Added targeted detection for the SC self-healing WordPress malware family described by Sucuri in September 2026.
* File Scanner now checks SC persistence indicators including hidden `wp-content` PHP loaders, SC auto-prepend marker, suspicious `auto_prepend_file` directives, known `hyper-engine-kit` paths, random hex ZIP restore bundles, drop-in/theme rebuild behavior, and shared-memory API use.
* Database Malware Scanner now flags `sc_*`, `_transient_sc_*`, and `_transient_timeout_sc_*` option names, detects gzip+Base64 option payloads that decompress to PHP, checks SC markers in cron/options, and performs a best-effort read-only audit of database triggers on WordPress user tables.
* SC option-name matches are High by themselves to limit false positives; stronger payload/loader indicators can elevate the same infection to Critical.

= 1.17.3 =
* Added optional Antispam protection for the classic WooCommerce My Account registration form.
* Added optional Antispam protection and a separate per-IP rate limit for the classic WooCommerce lost-password request form.
* Extended Math CAPTCHA to protected registration and lost-password forms while leaving WooCommerce checkout and Store API flows untouched.
* Updated the WordPress.org compatibility declaration to Tested up to WordPress 7.1.

= 1.17.2 =
* Added an optional Math CAPTCHA for native WordPress comments and WooCommerce reviews with Off, Always, and Only for suspicious visitors modes.
* Suspicious mode uses recent local spam/reject history for the visitor IP and proximity to the configured comment rate limit without external CAPTCHA services.
* Math challenges are signed, time-limited, and validated server-side without exposing the expected answer in HTML or JavaScript.

= 1.17.1 =
* Improved the WordPress.org short description and feature headings to better highlight malware scanning, vulnerability scanning, 2FA, brute-force login protection, audit logging, and hardening.
* Updated the plugin display name to highlight Malware Scanner, 2FA, and Login Protection.
* Updated the plugin contact email shown in the administration footer.

= 1.17.0 =
* Added an optional Data hiding setting to disable public RSS and Atom feeds, remove feed discovery links, and return 404 for feed requests.
* Added read-only Active Sessions view under Audit Log. Session data is loaded only when the tab is opened.
* Added lightweight on-demand Live Traffic. Monitoring starts only while the Live Traffic tab is open, keeps no traffic history, and stops automatically shortly after the tab is closed.
* Live Traffic shows guest/logged-in status, resolved IP, current page, browser/device, and last activity; sensitive query parameters are redacted.

= 1.16.2 =
- Reduced malware-scanner false positives in risky `.htaccess` `FilesMatch` analysis by evaluating each block independently and ignoring comment-only public grants.
- Reworked request-controlled `include`/`require` detection to use PHP language tokens, preventing identifiers such as `require_jetpack_authentication()` from being misclassified as PHP `require` statements.
- Refined file-scan scoring so filename/location-only indicators remain High instead of becoming Critical through score aggregation; PHP files and double-extension PHP files in uploads remain strong High findings.
- Changed hidden PHP markers inside static/media files from automatic Critical to High unless stronger execution behaviour is also detected.
- Recalculate active severity counters after false-positive, ignore, quarantine, and restore actions so non-open findings no longer inflate Critical/High notification counts.

= 1.16.1 =
- Reworked filesystem location resolution to use WordPress path APIs and plugin-file-derived paths instead of operational ABSPATH and WordPress filesystem plugin-directory helpers.
- Improved support for non-standard WordPress core, content, plugins, themes, uploads, and home-directory layouts, including safer .htaccess location handling.
- Reworked direct database queries to use prepared wpdb statements, including %i placeholders for table and column identifiers and placeholders for all dynamic values.
- Added safe failure handling when required WordPress paths or .htaccess marker helpers cannot be resolved.

= 1.16.0 =

* Added optional read-only Database Malware Scanner to manual Quick and Full scans.
* Added separate Database findings results, severity counts, scan-history counts, and JSON report output.
* Added context-aware behavioural detection and safe explicit-payload decoding without requiring a remote database-malware signature feed.
* Quick database scans inspect `wp_options`; Full database scans additionally inspect `wp_posts.post_content` and `wp_postmeta.meta_value` in bounded batches.

= 1.15.1 =

* Added a persistent current-results snapshot for the automatic Suspicious .htaccess Scanner.
* Added an expandable findings table under System Tweaks → Server Rules Protection showing severity, file path, line number, detected rule, and the matched/redacted directive.
* Kept Audit Log as the historical event record while the System Tweaks table reflects only the most recently completed automatic scan.
* Added upgrade-safe messaging for 1.15.0 scan summaries that did not yet store file-level finding details.

= 1.15.0 =

* Added Server Rules Integrity + Auto-Heal, Upload Directory Shield, and the daily Suspicious .htaccess Scanner.
* Integrated suspicious .htaccess analysis into manual Quick and Full malware scans when enabled.

= 1.14.4 =

* Removed the plugin-only interface language selector so the administration interface follows the locale selected by WordPress for each user.
* Removed the separate Email language setting. Global security emails use the WordPress site language, while user-specific 2FA messages use the recipient’s WordPress language.
* Replaced custom text-domain gettext overrides with WordPress native just-in-time language-pack loading and locale switching.
* Kept compatibility handling for language-dependent event and scan text stored by older plugin versions without bundling translation catalogs.

= 1.14.3 =

* Removed all bundled compiled translation catalogs; runtime translations now come from WordPress.org language packs.
* Removed direct uses of WordPress internal plugin/content directory constants and switched directory resolution to WordPress APIs.
* Updated plugin-name lookup to use WordPress plugin metadata instead of constructing plugin file paths manually.
* Clarified the Hard Guard vulnerability intelligence external-service disclosure, including a direct service URL and privacy-information link.
* Changed automatic Hard Guard vulnerability-feed downloads to opt-in for new installations; the default is now disabled until an administrator enables them.
* Corrected the WordPress.org checksum disclosure to describe the Core checksum request actually performed by this release.

= 1.14.2 =

* Fixed the per-user interface language selector regression introduced in 1.14.0.
* Restored the bundled `.l10n.php` runtime catalogs required when the selected Hard Guard Security language differs from the WordPress dashboard locale.
* Installed WordPress.org language-pack messages take precedence over bundled messages while the bundled catalog remains a fallback.

= 1.14.0 =

* Prepared the package for WordPress.org review: removed bundled compiled translation catalogs and the obsolete `load_plugin_textdomain()` call.
* Updated country.is documentation to the current source repository and clarified service usage/privacy information.
* Removed the global PHP `ini_set()` error-display override; System Tweaks now reports those values diagnostically only.
* Replaced the plugin-managed front-end `ob_start()` callback with WordPress' managed template enhancement output buffer.
* Replaced hardcoded `wp-includes` path segments with the native `WPINC` constant where applicable.
* Switched the emergency login redirect to WordPress `site_url()` handling so subdirectory installations resolve the core login endpoint correctly.
* Expanded external-service disclosure for the signed Hard Guard vulnerability intelligence feed.

= 1.13.1 =

* Added a privacy-preserving signed version index to the threat-intelligence feed so outdated WordPress.org plugins, themes and Core can be detected locally without transmitting installed inventory.
* Kept the feed schema backward-compatible: older 1.13.0 clients accept the extended signed feed and ignore the optional version index.
* Vulnerable components can now also be reported as Outdated instead of suppressing the update finding.
* Added version-index status and a clear warning when a production feed has not yet been rebuilt with version records.

= 1.13.0 =

* Added local Vulnerability Monitoring for WordPress Core, plugins, and themes as a separate Full/Automatic Scan stage.
* Added separate Vulnerable and Outdated result categories so available updates are never mislabeled as known security vulnerabilities.
* Added optional signed Hard Guard vulnerability-database updates every 12 hours, immutable hash-addressed local cache files, anti-rollback checks, and fail-safe retention of the previous verified database.
* Feed downloads use a neutral Hard-Guard-Security User-Agent and do not send the site URL, plugin/theme inventory, installed versions, file names, or scan results.
* Added Critical/High/Medium/Low vulnerability counts, CVE/HGSA identifiers, CVSS, fixed version, active/inactive status, and known-exploited flags.
* Added new/changed vulnerability state tracking so email alerts are not repeated unchanged on every automatic scan.
* Added local Outdated detection using WordPress' existing update transients without initiating an additional update request.
* Added a manual signed-database refresh control, automatic-update toggle, database generation/advisory status, stale/bootstrap warnings, and per-scan threat-database snapshot metadata.
* Added a server-side feed-builder package for CVE List V5, GitHub Advisory Database, CISA KEV, reviewed WordPress mappings, and optional NVD enrichment.

= 1.12.0 =

* Added Scanner mode selection: MANUAL or AUTOMATIC.
* Automatic mode runs a Full Scan every configurable 1–365 days; the default interval is 7 days.
* Automatic scans run in bounded WP-Cron batches and continue through single scheduled step events instead of requiring one long PHP request.
* Added a database advisory lock around the automatic runner to prevent overlapping cron workers from processing the same scan concurrently.
* Added next automatic scan status and a warning when built-in WP-Cron spawning is disabled.
* Manual Quick Scan and Full Scan remain available while Automatic mode is enabled.
* Scan results and history now identify whether each run was Manual or Automatic.
* Switching back to Manual mode cancels pending automatic scan jobs and safely stops a running automatic scan.

= 1.11.0 =

* Added explicit hardened client-IP sources: REMOTE_ADDR, X-Forwarded-For, X-Real-IP, CF-Connecting-IP, and RFC 7239 Forwarded.
* X-Forwarded-For and Forwarded chains are now evaluated from the trusted server side toward the visitor, stopping at the first untrusted hop.
* Malformed, oversized, incomplete, or excessively long forwarded chains fail safely to REMOTE_ADDR.
* Added Proxy diagnostics showing the direct peer, trusted-proxy state, selected source, received headers, resolved visitor IP, and fallback reason.
* New installations default to REMOTE_ADDR only; upgraded sites with existing trusted proxies retain pre-1.11 behavior in a clearly marked Legacy automatic mode until an explicit source is selected.
* Added Polish translations for the new proxy hardening and diagnostics interface.

= 1.10.36 =

* Added dedicated Audit Log → Logins & IP blocks statistics for 24 hours, 7 days, and 30 days.
* Added failed-login and lockout trend chart, suspicious IP ranking, and current active IP lockout table.
* Updated Dashboard security KPIs with unique blocked IPs and current active lockouts; statistics are now linked to detailed Audit Log views.
* Changed Audit Log Overview IP ranking to count only suspicious authentication and blocking activity.
* Added Polish translations for the new login-security statistics interface.

= 1.10.35 =

* Prepared the free WordPress.org edition.
* Added a voluntary PayPal donation panel limited to Hard Guard Security screens and a Donate link in the plugin row.
* Added WordPress personal-data exporter and eraser integration.
* Added Plugin URI and Author URI and shortened the plugin header description.
* Removed the network-only header so the plugin can be activated per site or network-wide.
* Expanded external-service and privacy disclosures.
* Split the long historical changelog into `changelog.txt` and reduced `readme.txt` size.
* Updated bundled translation catalogs for the new donation interface.

For earlier releases, see `changelog.txt` included with the plugin.

Threat-intelligence signing: the detached Ed25519 signature covers the canonical JSON payload. Gzip is transport/storage compression only, so transparent HTTP decompression does not affect signature verification.
