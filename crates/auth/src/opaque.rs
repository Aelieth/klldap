use crate::types::UserId;
use generic_array::GenericArray;
use opaque_ke::ciphersuite::CipherSuite;
use rand::{CryptoRng, RngCore};

#[derive(thiserror::Error, Debug)]
pub enum AuthenticationError {
    #[error("Protocol error: `{0}`")]
    ProtocolError(#[from] opaque_ke::errors::ProtocolError),
}

pub type AuthenticationResult<T> = std::result::Result<T, AuthenticationError>;

impl AuthenticationError {
    /// What the server's finish answers when the client's proof does not verify.
    pub fn failed_proof() -> Self {
        Self::ProtocolError(opaque_ke::errors::ProtocolError::InvalidLoginError)
    }
}

pub use opaque_ke::keypair::{PrivateKey, PublicKey};
pub type KeyPair = opaque_ke::keypair::KeyPair<opaque_ke::Ristretto255>;

pub struct ArgonHasher;

/// OPAQUE's KSF, not a password hash: the salt is fixed and public by design.
impl ArgonHasher {
    const SALT: &'static [u8] = b"lldap_opaque_salt";
    const HASH_LEN: usize = 128;
    const MEM_COST_KIB: u32 = 50 * 1024; // 50 MB, in KiB
    const TIME_COST: u32 = 1;
    const LANES: u32 = 1;
}

/// Must match the old SlowHash output so existing password files still verify.
pub struct ArgonKsf;

impl Default for ArgonKsf {
    fn default() -> Self {
        ArgonKsf
    }
}

impl opaque_ke::ksf::Ksf for ArgonKsf {
    fn hash<L: generic_array::ArrayLength<u8>>(
        &self,
        input: GenericArray<u8, L>,
    ) -> Result<GenericArray<u8, L>, opaque_ke::errors::InternalError> {
        let params = argon2::Params::new(
            ArgonHasher::MEM_COST_KIB,
            ArgonHasher::TIME_COST,
            ArgonHasher::LANES,
            Some(ArgonHasher::HASH_LEN),
        )
        .map_err(|_| opaque_ke::errors::InternalError::KsfError)?;
        let mut hash = [0u8; ArgonHasher::HASH_LEN];
        argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
            .hash_password_into(&input, ArgonHasher::SALT, &mut hash)
            .map_err(|_| opaque_ke::errors::InternalError::KsfError)?;

        let mut output: GenericArray<u8, L> = GenericArray::default();
        let copy_len = std::cmp::min(hash.len(), L::to_usize());
        output.as_mut_slice()[..copy_len].copy_from_slice(&hash[..copy_len]);
        Ok(output)
    }
}

pub struct DefaultSuite;
impl CipherSuite for DefaultSuite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = opaque_ke::TripleDh<opaque_ke::Ristretto255, sha2::Sha512>;
    type Ksf = ArgonKsf;
}

#[cfg(feature = "opaque_client")]
pub mod client {
    pub use super::*;
    pub mod registration {
        pub use super::*;
        pub type ClientRegistration = opaque_ke::ClientRegistration<DefaultSuite>;
        pub type ClientRegistrationStartResult =
            opaque_ke::ClientRegistrationStartResult<DefaultSuite>;
        pub type ClientRegistrationFinishResult =
            opaque_ke::ClientRegistrationFinishResult<DefaultSuite>;
        pub type RegistrationResponse = opaque_ke::RegistrationResponse<DefaultSuite>;
        pub use opaque_ke::ClientRegistrationFinishParameters;
        pub fn start_registration<R: RngCore + CryptoRng>(
            password: &[u8],
            rng: &mut R,
        ) -> AuthenticationResult<ClientRegistrationStartResult> {
            Ok(ClientRegistration::start(rng, password)?)
        }

        pub fn finish_registration<R: RngCore + CryptoRng>(
            registration_start: ClientRegistration,
            password: &[u8],
            registration_response: RegistrationResponse,
            rng: &mut R,
        ) -> AuthenticationResult<ClientRegistrationFinishResult> {
            Ok(registration_start.finish(
                rng,
                password,
                registration_response,
                ClientRegistrationFinishParameters::default(),
            )?)
        }
    }

    pub mod login {
        pub use super::*;
        pub type ClientLogin = opaque_ke::ClientLogin<DefaultSuite>;
        pub type ClientLoginFinishResult = opaque_ke::ClientLoginFinishResult<DefaultSuite>;
        pub type ClientLoginStartResult = opaque_ke::ClientLoginStartResult<DefaultSuite>;
        pub type CredentialResponse = opaque_ke::CredentialResponse<DefaultSuite>;
        pub type CredentialFinalization = opaque_ke::CredentialFinalization<DefaultSuite>;
        pub use opaque_ke::ClientLoginFinishParameters;

        pub fn start_login<R: RngCore + CryptoRng>(
            password: &str,
            rng: &mut R,
        ) -> AuthenticationResult<ClientLoginStartResult> {
            Ok(ClientLogin::start(rng, password.as_bytes())?)
        }

        pub fn finish_login<R: RngCore + CryptoRng>(
            login_start: ClientLogin,
            password: &[u8],
            login_response: CredentialResponse,
            rng: &mut R,
        ) -> AuthenticationResult<ClientLoginFinishResult> {
            finish_login_in_context(login_start, password, login_response, &[], rng)
        }

        pub fn finish_login_in_context<R: RngCore + CryptoRng>(
            login_start: ClientLogin,
            password: &[u8],
            login_response: CredentialResponse,
            context: &[u8],
            rng: &mut R,
        ) -> AuthenticationResult<ClientLoginFinishResult> {
            let parameters = ClientLoginFinishParameters {
                context: Some(context),
                ..Default::default()
            };
            Ok(login_start.finish(rng, password, login_response, parameters)?)
        }
    }
}

#[cfg(feature = "opaque_server")]
pub mod server {
    pub use super::*;
    pub type ServerRegistration = opaque_ke::ServerRegistration<DefaultSuite>;
    pub type ServerSetup = opaque_ke::ServerSetup<DefaultSuite>;

    pub fn generate_random_private_key() -> ServerSetup {
        let mut rng = rand::rngs::OsRng;
        ServerSetup::new(&mut rng)
    }

    pub mod registration {
        pub use super::*;
        pub type RegistrationRequest = opaque_ke::RegistrationRequest<DefaultSuite>;
        pub type RegistrationUpload = opaque_ke::RegistrationUpload<DefaultSuite>;
        pub type ServerRegistrationStartResult =
            opaque_ke::ServerRegistrationStartResult<DefaultSuite>;
        pub fn start_registration(
            server_setup: &ServerSetup,
            registration_request: RegistrationRequest,
            username: &UserId,
        ) -> AuthenticationResult<ServerRegistrationStartResult> {
            Ok(ServerRegistration::start(
                server_setup,
                registration_request,
                username.as_str().as_bytes(),
            )?)
        }

        pub fn get_password_file(registration_upload: RegistrationUpload) -> ServerRegistration {
            ServerRegistration::finish(registration_upload)
        }
    }

    pub mod login {
        pub use super::*;
        pub type CredentialFinalization = opaque_ke::CredentialFinalization<DefaultSuite>;
        pub type CredentialRequest = opaque_ke::CredentialRequest<DefaultSuite>;
        pub type ServerLogin = opaque_ke::ServerLogin<DefaultSuite>;
        pub type ServerLoginStartResult = opaque_ke::ServerLoginStartResult<DefaultSuite>;
        pub type ServerLoginFinishResult = opaque_ke::ServerLoginFinishResult<DefaultSuite>;
        pub use opaque_ke::ServerLoginParameters;

        pub fn start_login<R: RngCore + CryptoRng>(
            rng: &mut R,
            server_setup: &ServerSetup,
            password_file: Option<ServerRegistration>,
            credential_request: CredentialRequest,
            username: &UserId,
        ) -> AuthenticationResult<ServerLoginStartResult> {
            start_login_in_context(
                rng,
                server_setup,
                password_file,
                credential_request,
                username,
                &[],
            )
        }

        pub fn start_login_in_context<R: RngCore + CryptoRng>(
            rng: &mut R,
            server_setup: &ServerSetup,
            password_file: Option<ServerRegistration>,
            credential_request: CredentialRequest,
            username: &UserId,
            context: &[u8],
        ) -> AuthenticationResult<ServerLoginStartResult> {
            let parameters = ServerLoginParameters {
                context: Some(context),
                ..Default::default()
            };
            Ok(ServerLogin::start(
                rng,
                server_setup,
                password_file,
                credential_request,
                username.as_str().as_bytes(),
                parameters,
            )?)
        }

        pub fn finish_login(
            login_start: ServerLogin,
            credential_finalization: CredentialFinalization,
        ) -> AuthenticationResult<ServerLoginFinishResult> {
            Ok(login_start.finish(credential_finalization, ServerLoginParameters::default())?)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::login::{ServerLoginStart, ServerLoginStartResponse, envelope_key_context};

    const PASSWORD: &str = "correct horse battery staple";

    fn registered(setup: &server::ServerSetup, user: &UserId) -> server::ServerRegistration {
        let mut rng = rand::rngs::OsRng;
        let password = PASSWORD.as_bytes();
        let start = client::registration::start_registration(password, &mut rng).unwrap();
        let answer = server::registration::start_registration(setup, start.message, user).unwrap();
        let upload = client::registration::finish_registration(
            start.state,
            password,
            answer.message,
            &mut rng,
        )
        .unwrap();
        server::registration::get_password_file(upload.message)
    }

    #[test]
    fn test_a_login_finishes_only_when_both_sides_hold_the_same_envelope_key() {
        type Row = (
            &'static str,
            Vec<u8>,
            Option<&'static str>,
            &'static str,
            bool,
        );
        let mut rng = rand::rngs::OsRng;
        let setup = server::ServerSetup::new(&mut rng);
        let alice = UserId::new("alice");
        let file = registered(&setup, &alice);
        let (key, other) = (Some("the server's key"), Some("another key"));
        let bound = envelope_key_context(key);
        let rows: [Row; 7] = [
            ("the same key", bound.clone(), key, PASSWORD, true),
            (
                "another key in the answer",
                bound.clone(),
                other,
                PASSWORD,
                false,
            ),
            (
                "the key taken out of the answer",
                bound.clone(),
                None,
                PASSWORD,
                false,
            ),
            (
                "the ask taken out of the start",
                Vec::new(),
                None,
                PASSWORD,
                false,
            ),
            ("a key put into an answer", Vec::new(), key, PASSWORD, false),
            (
                "none on both sides",
                envelope_key_context(None),
                None,
                PASSWORD,
                true,
            ),
            (
                "the same key and a wrong password",
                bound,
                key,
                "wrong password",
                false,
            ),
        ];
        for (row, context, answered, password, finishes) in rows {
            let start = client::login::start_login(password, &mut rng).unwrap();
            let file = Some(file.clone());
            let started = server::login::start_login_in_context(
                &mut rng,
                &setup,
                file,
                start.message,
                &alice,
                &context,
            )
            .unwrap();
            let answer = ServerLoginStart {
                response: ServerLoginStartResponse {
                    server_data: String::new(),
                    credential_response: started.message,
                },
                kerberos_envelope_key: answered.map(str::to_owned),
            };
            let finished =
                crate::login::finish_bound(start.state, password.as_bytes(), answer, &mut rng);
            let got = finished.and_then(|(request, held)| {
                server::login::finish_login(started.state, request.credential_finalization)?;
                Ok(held)
            });
            let want = finishes.then(|| answered.map(str::to_owned));
            assert_eq!(got.ok(), want, "{row}");
        }
    }

    #[test]
    fn test_a_start_in_no_context_is_todays_login() {
        let mut rng = rand::rngs::OsRng;
        let setup = server::ServerSetup::new(&mut rng);
        let alice = UserId::new("alice");
        let file = registered(&setup, &alice);
        let start = client::login::start_login(PASSWORD, &mut rng).unwrap();
        let started =
            server::login::start_login(&mut rng, &setup, Some(file), start.message, &alice)
                .unwrap();
        let finish = client::login::finish_login(
            start.state,
            PASSWORD.as_bytes(),
            started.message,
            &mut rng,
        )
        .unwrap();
        assert!(server::login::finish_login(started.state, finish.message).is_ok());
    }

    #[test]
    fn test_argon_ksf_matches_pinned_rust_argon2_vector() {
        use opaque_ke::ksf::Ksf;
        // Captured from rust-argon2 2.1.0 for [0x42; 64]; pins bit-for-bit parity.
        const EXPECTED: [u8; 64] = [
            0xbd, 0x09, 0xac, 0xe4, 0xf2, 0x9e, 0x7e, 0x1b, 0xf9, 0x01, 0x27, 0xb6, 0x75, 0x55,
            0xe4, 0x2e, 0xc3, 0x08, 0x08, 0x07, 0x58, 0xa8, 0xf7, 0x74, 0xf5, 0x52, 0xe2, 0x2b,
            0xcb, 0x3d, 0x1d, 0x88, 0xa2, 0x23, 0xed, 0x27, 0xe7, 0xb5, 0xa0, 0x43, 0x20, 0xc7,
            0xf7, 0x5a, 0x3f, 0x37, 0x1c, 0xd8, 0x86, 0x36, 0x8b, 0x31, 0x7a, 0x83, 0x82, 0xb3,
            0x66, 0xe6, 0x7a, 0xcd, 0x69, 0x3d, 0x5b, 0xc1,
        ];
        let input = GenericArray::<u8, generic_array::typenum::U64>::from([0x42u8; 64]);
        let out = ArgonKsf.hash(input).unwrap();
        assert_eq!(out.as_slice(), &EXPECTED);
    }

    #[test]
    fn test_login_accepts_085_rust_argon2_registration() {
        // Serialized ServerSetup (128 B) and ServerRegistration (192 B) for "alice" / PASSWORD
        // captured from 0.8.5's rust-argon2 2.1.0 implementation at 820a0dd5.
        const SETUP_085: [u8; 128] = [
            0x01, 0xcd, 0x16, 0xfe, 0x94, 0x26, 0x27, 0xb2, 0x63, 0x5c, 0xb4, 0xa2, 0xbe, 0xf6,
            0x78, 0xb1, 0x46, 0x4e, 0x95, 0x48, 0x1b, 0x99, 0xac, 0xec, 0x9a, 0x2b, 0xb5, 0xc2,
            0xc5, 0x24, 0x8c, 0xc5, 0x95, 0x96, 0x28, 0xa2, 0x6d, 0x9e, 0x44, 0x62, 0x18, 0x6b,
            0x4a, 0x6c, 0x4a, 0xc9, 0xf0, 0x74, 0xb8, 0xe0, 0xf1, 0x90, 0x6f, 0xfb, 0xf2, 0xe7,
            0xe1, 0x19, 0x93, 0x85, 0x41, 0xf5, 0x11, 0x4e, 0xed, 0xd6, 0xb1, 0x55, 0x5c, 0x3f,
            0xa9, 0xea, 0x64, 0xbb, 0x2e, 0xb3, 0x26, 0x17, 0xb5, 0xda, 0x1b, 0x96, 0xf7, 0x9b,
            0x75, 0x75, 0xe9, 0x85, 0xac, 0xfe, 0xa7, 0x54, 0xfb, 0xe6, 0xb0, 0x0c, 0x74, 0xd5,
            0x4d, 0x1b, 0x84, 0xcf, 0xf7, 0x3d, 0x23, 0xa5, 0xff, 0x99, 0x8e, 0x6e, 0x3d, 0x07,
            0xf8, 0x04, 0x42, 0x27, 0x61, 0x2f, 0x16, 0x3c, 0x91, 0xca, 0x2f, 0x8f, 0xc4, 0xf1,
            0x82, 0x43,
        ];
        const REG_085: [u8; 192] = [
            0x58, 0xc0, 0x66, 0x65, 0xb4, 0xb4, 0xcb, 0xe2, 0x22, 0xd6, 0xc4, 0x30, 0xd1, 0xa1,
            0x1f, 0x7f, 0x87, 0x00, 0xf3, 0x81, 0xef, 0xe2, 0xfb, 0xda, 0x0c, 0x30, 0x22, 0x7b,
            0xbe, 0x31, 0x3a, 0x55, 0xc5, 0xe2, 0x2f, 0x23, 0x21, 0xe5, 0x7f, 0x3f, 0x47, 0x34,
            0x6e, 0x01, 0x81, 0xf7, 0xdf, 0x36, 0xaa, 0x2c, 0x1a, 0x66, 0x73, 0xcb, 0x3c, 0xd2,
            0x56, 0x59, 0xab, 0xb1, 0x2c, 0x79, 0x34, 0x4d, 0x42, 0x3d, 0x6b, 0x6f, 0xb7, 0x63,
            0x9e, 0xaa, 0x31, 0x85, 0x8f, 0x25, 0x42, 0xef, 0x7a, 0xdb, 0x44, 0x22, 0x25, 0x7c,
            0x2d, 0xab, 0x8a, 0x00, 0xd4, 0xbe, 0xe1, 0x51, 0x21, 0xe6, 0x77, 0xbe, 0x48, 0x92,
            0x45, 0x8c, 0xe3, 0xfb, 0x8f, 0x82, 0xeb, 0xfd, 0x3e, 0x5f, 0x79, 0x49, 0x03, 0xe4,
            0x6c, 0xa4, 0xd6, 0x09, 0xe7, 0x90, 0x9f, 0x31, 0xae, 0x15, 0x36, 0xa8, 0x7b, 0x24,
            0xb1, 0x8b, 0xcc, 0xa1, 0x33, 0xbd, 0x58, 0x60, 0x03, 0x9e, 0xc2, 0x5c, 0xc2, 0xc3,
            0xdf, 0xa6, 0xd2, 0x7e, 0x09, 0x31, 0x7d, 0xfd, 0x7a, 0x14, 0x86, 0xc6, 0x26, 0x62,
            0xd9, 0x8c, 0x09, 0xd1, 0xa3, 0x07, 0x3b, 0x97, 0xc3, 0xb8, 0xaf, 0xce, 0xb2, 0x21,
            0x9c, 0x14, 0x6f, 0x12, 0x35, 0xe4, 0x15, 0x10, 0x64, 0x11, 0x25, 0xa3, 0x75, 0x0b,
            0x24, 0x2f, 0x18, 0x5e, 0x12, 0x21, 0x2b, 0x97, 0x52, 0xc2,
        ];

        let mut rng = rand::rngs::OsRng;
        let setup = server::ServerSetup::deserialize(&SETUP_085).unwrap();
        let file = server::ServerRegistration::deserialize(&REG_085).unwrap();
        let alice = UserId::new("alice");

        let start = client::login::start_login(PASSWORD, &mut rng).unwrap();
        let started =
            server::login::start_login(&mut rng, &setup, Some(file.clone()), start.message, &alice)
                .unwrap();
        let finish = client::login::finish_login(
            start.state,
            PASSWORD.as_bytes(),
            started.message,
            &mut rng,
        )
        .unwrap();
        let srv_finish = server::login::finish_login(started.state, finish.message).unwrap();
        assert_eq!(finish.session_key, srv_finish.session_key);

        let bad_start = client::login::start_login("wrong password", &mut rng).unwrap();
        let bad_started =
            server::login::start_login(&mut rng, &setup, Some(file), bad_start.message, &alice)
                .unwrap();
        let bad_finish = client::login::finish_login(
            bad_start.state,
            b"wrong password",
            bad_started.message,
            &mut rng,
        );
        assert!(bad_finish.is_err());
    }
}
