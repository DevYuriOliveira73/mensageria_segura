pub struct AuthenticatedUser {
    pub connection_id: String,
    pub subject: String,
    pub email: String,
    pub email_verified: bool,
    pub name: Option<String>,
    pub id_token: String,
}

pub enum OAuthEvent {
    Authenticated {
        state: String,
        user: AuthenticatedUser,
    },
    Rejected {
        state: String,
    },
}