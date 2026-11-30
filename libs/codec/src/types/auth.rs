use crate::Options;

/// `auth.User`.
#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct User {
    #[config(always)]
    pub username: String,
    #[config(always)]
    pub password: String,
}
