-- Per-application "only from registered devices" (task #1247, ADR-0083).
--
-- When 1, a code (or SAML assertion) for this application is issued only when the current browser's device mark is
-- one of the user's registered devices, or the sign-in was approved in the authenticator app. Unlike the tenant setting
-- REGISTERED_DEVICE_REQUIRED (ADR-0079), it applies regardless of the user's home tenant (root users included).
-- expand only: old binaries do not read the column, and the default 0 keeps every existing application as before.
ALTER TABLE applications
    ADD COLUMN registered_device_required TINYINT(1) NOT NULL DEFAULT 0
        COMMENT '1 = codes for this app are issued only on registered devices or app approval (ADR-0083)';
