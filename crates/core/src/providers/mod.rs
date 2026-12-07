//! Built-in OAuth 2.0 and OAuth 1.0a social authentication drivers.
//!
//! Includes all 10 BookStack social drivers (`google`, `github`, `slack`, `facebook`, `azure`,
//! `okta`, `gitlab`, `twitch`, `discord`, `twitter`) plus `slack-openid`.

pub mod azure;
pub mod discord;
pub mod facebook;
pub mod github;
pub mod gitlab;
pub mod google;
pub mod okta;
pub mod slack;
pub mod twitch;
pub mod twitter;

pub use azure::AzureProvider;
pub use discord::DiscordProvider;
pub use facebook::FacebookProvider;
pub use github::GithubProvider;
pub use gitlab::GitlabProvider;
pub use google::GoogleProvider;
pub use okta::OktaProvider;
pub use slack::{SlackOpenIdProvider, SlackProvider};
pub use twitch::TwitchProvider;
pub use twitter::TwitterProvider;
