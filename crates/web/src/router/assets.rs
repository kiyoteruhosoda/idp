//! Static assets: styles, icons and scripts.

use super::*;

/// The stylesheet, the logo and the icons.
pub(super) fn styles_and_icons() -> Router<WebState> {
    Router::new()
        .route("/assets/app.css", get(stylesheet::app_css))
        .route("/assets/assay.svg", get(stylesheet::assay_svg))
        .route(
            "/assets/icons/assay-192.png",
            get(stylesheet::assay_192_png),
        )
        .route(
            "/assets/icons/assay-512.png",
            get(stylesheet::assay_512_png),
        )
        .route(
            "/assets/icons/assay-maskable-512.png",
            get(stylesheet::assay_maskable_512_png),
        )
}

/// The scripts the pages load.
pub(super) fn scripts() -> Router<WebState> {
    Router::new()
        .route("/assets/console.js", get(console_script::console_js))
        .route(
            "/assets/button-pending.js",
            get(submit_feedback_script::button_pending_js),
        )
        .route("/assets/theme.js", get(submit_feedback_script::theme_js))
        .route(
            "/assets/submit-feedback.js",
            get(submit_feedback_script::submit_feedback_js),
        )
        // Screen-specific scripts (former inline scripts. SEC12).
        .route(
            "/assets/passkey-login.js",
            get(page_scripts::passkey_login_js),
        )
        .route(
            "/assets/app-approval-login.js",
            get(page_scripts::app_approval_login_js),
        )
        .route(
            "/assets/passkey-register.js",
            get(page_scripts::passkey_register_js),
        )
        .route(
            "/assets/account-setup.js",
            get(page_scripts::account_setup_js),
        )
        .route("/assets/share-link.js", get(page_scripts::share_link_js))
        .route(
            "/assets/password-visibility.js",
            get(page_scripts::password_visibility_js),
        )
        .route("/assets/rp-logout.js", get(page_scripts::rp_logout_js))
        .route("/assets/auto-submit.js", get(page_scripts::auto_submit_js))
        .route("/assets/client-form.js", get(page_scripts::client_form_js))
        .route("/assets/local-time.js", get(page_scripts::local_time_js))
        .route("/assets/list-filter.js", get(page_scripts::list_filter_js))
        .route("/assets/live-search.js", get(page_scripts::live_search_js))
        .route(
            "/assets/vendor/bootstrap.min.css",
            get(vendor_assets::bootstrap_css),
        )
        .route(
            "/assets/vendor/bootstrap.bundle.min.js",
            get(vendor_assets::bootstrap_js),
        )
        .route(
            "/assets/vendor/fontawesome/css/all.min.css",
            get(vendor_assets::fontawesome_css),
        )
        .route(
            "/assets/vendor/fontawesome/webfonts/fa-solid-900.woff2",
            get(vendor_assets::fa_solid_woff2),
        )
        .route(
            "/assets/vendor/fontawesome/webfonts/fa-regular-400.woff2",
            get(vendor_assets::fa_regular_woff2),
        )
        .route(
            "/assets/vendor/fontawesome/webfonts/fa-brands-400.woff2",
            get(vendor_assets::fa_brands_woff2),
        )
        .route(
            "/assets/vendor/fontawesome/webfonts/fa-v4compatibility.woff2",
            get(vendor_assets::fa_v4compatibility_woff2),
        )
        .route("/assets/react/app.js", get(react_assets::app_js))
}
