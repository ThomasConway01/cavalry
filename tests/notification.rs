// Written by Thomas Conway
//! Shows a real notification. Needs a desktop:
//!
//!     cargo test --test notification -- --ignored

#[tokio::test]
#[ignore = "shows a notification on this desktop"]
async fn the_desktop_shows_a_notification() {
    let text = "It is under attack: credential stuffing, SQL injection and path traversal";
    assert!(cavalry::notify::show("Helping shop-01", text).await);
}
