// Sealighter error codes - mirrors the original C++ error codes

/// No Config file supplied
pub const SEALIGHTER_ERROR_NOCONFIG: i32 = 1;

/// Failed to register ctrl+c handler
pub const SEALIGHTER_ERROR_CTRL_C_REGISTER: i32 = 3;

/// Failed to parse session properties
pub const SEALIGHTER_ERROR_PARSE_CONFIG_PROPS: i32 = 4;

/// No user or kernel providers in config
pub const SEALIGHTER_ERROR_PARSE_NO_PROVIDERS: i32 = 7;

/// Bad output format in config
pub const SEALIGHTER_ERROR_OUTPUT_FORMAT: i32 = 8;

/// Failed to define any ETW Session
pub const SEALIGHTER_ERROR_NO_SESSION_CREATED: i32 = 11;

/// Config file doesn't exist
pub const SEALIGHTER_ERROR_MISSING_CONFIG: i32 = 12;

/// Couldn't open output stream to output file
pub const SEALIGHTER_ERROR_OUTPUT_FILE: i32 = 13;

/// Failed to resolve the specified provider
pub const SEALIGHTER_ERROR_NO_PROVIDER: i32 = 14;

/// The processing thread of a tapped ETW session failed (other than access denied, which
/// exits with `SEALIGHTER_ERROR_NO_SESSION_CREATED`)
pub const SEALIGHTER_ERROR_SESSION_PROCESSING: i32 = 15;
