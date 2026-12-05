pub struct AuthenticatedUser {
    pub connection_id: String,
    pub subject: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub name: Option<String>,
}