//! Shared FTP control-channel command engine.
//!
//! Every command below operates on a [`Transport`], so the plain-FTP client
//! and the FTPS client (whose TLS connection also implements [`Transport`])
//! share one implementation instead of duplicating the sequences.

use crate::client::{extract_quoted_path, parse_ftp_timestamp, validate_ftp_input, FtpError};
use crate::command::{FtpCommand, FtpResponse, Transport};

/// Send a command on the control connection.
pub fn send_cmd(t: &mut dyn Transport, cmd: &str) -> Result<(), FtpError> {
    FtpCommand::send(t, cmd)?;
    Ok(())
}

/// Read one complete FTP response from the control connection.
pub fn read_response(t: &mut dyn Transport) -> Result<FtpResponse, FtpError> {
    let resp = FtpResponse::read(t)?;
    log::debug!("FTP RESP: {} {}", resp.code, resp.text);
    Ok(resp)
}

/// Authenticate with USER/PASS, rejecting an OPIE/S-KEY one-time-password
/// challenge (unsupported).
pub fn login(t: &mut dyn Transport, user: &str, password: &str) -> Result<FtpResponse, FtpError> {
    validate_ftp_input(user)?;
    validate_ftp_input(password)?;
    send_cmd(t, &format!("USER {}", user))?;
    let resp = read_response(t)?;

    if resp.is_positive_completion {
        return Ok(resp);
    }

    if resp.is_positive_intermediate {
        let challenge = resp.text.to_ascii_lowercase();
        if challenge.contains("otp-md5")
            || challenge.contains("otp-md4")
            || challenge.contains("opiekey")
            || challenge.contains("opie-")
            || challenge.contains("s/key")
        {
            return Err(FtpError::CommandFailed {
                code: resp.code,
                message: format!(
                    "server requires OPIE/S-KEY one-time password, which is not supported: {}",
                    resp.text
                ),
            });
        }
        send_cmd(t, &format!("PASS {}", password))?;
        let pass_resp = read_response(t)?;

        if pass_resp.is_positive_completion {
            return Ok(pass_resp);
        }
        if pass_resp.is_permanent_negative {
            return Err(FtpError::LoginRefused(pass_resp.text));
        }
        return Err(FtpError::CommandFailed {
            code: pass_resp.code,
            message: pass_resp.text,
        });
    }

    Err(FtpError::LoginRefused(resp.text))
}

/// Change the working directory. Returns the response on success.
pub fn cwd(t: &mut dyn Transport, path: &str) -> Result<FtpResponse, FtpError> {
    validate_ftp_input(path)?;
    send_cmd(t, &format!("CWD {}", path))?;
    let resp = read_response(t)?;
    if resp.is_positive_completion {
        Ok(resp)
    } else {
        Err(command_failed(&resp))
    }
}

/// Change to the parent directory.
pub fn cdup(t: &mut dyn Transport) -> Result<FtpResponse, FtpError> {
    send_cmd(t, "CDUP")?;
    let resp = read_response(t)?;
    if resp.is_positive_completion {
        Ok(resp)
    } else {
        Err(command_failed(&resp))
    }
}

/// Query the current working directory.
pub fn pwd(t: &mut dyn Transport) -> Result<String, FtpError> {
    send_cmd(t, "PWD")?;
    let resp = read_response(t)?;
    if resp.is_positive_completion {
        extract_quoted_path(&resp.text).ok_or_else(|| {
            FtpError::ParseError(format!("cannot parse PWD response: {}", resp.text))
        })
    } else {
        Err(command_failed(&resp))
    }
}

/// Set the transfer type (`I` = binary, `A` = ASCII).
pub fn set_transfer_type(t: &mut dyn Transport, mode: char) -> Result<FtpResponse, FtpError> {
    send_cmd(t, &format!("TYPE {}", mode))?;
    let resp = read_response(t)?;
    if resp.is_positive_completion {
        Ok(resp)
    } else {
        Err(command_failed(&resp))
    }
}

/// Query a file size. `Ok(None)` means the server does not support SIZE.
pub fn size(t: &mut dyn Transport, filename: &str) -> Result<Option<u64>, FtpError> {
    validate_ftp_input(filename)?;
    send_cmd(t, &format!("SIZE {}", filename))?;
    let resp = read_response(t)?;

    if resp.is_positive_completion {
        resp.text
            .trim()
            .parse::<u64>()
            .map(Some)
            .map_err(|_| FtpError::ParseError(format!("cannot parse SIZE response: {}", resp.text)))
    } else if resp.code == 550 {
        Err(FtpError::FileNotFound(format!("SIZE {}", filename)))
    } else {
        Ok(None)
    }
}

/// Query a file's modification time. `Ok(None)` means the server does not
/// support MDTM.
pub fn mdtm(
    t: &mut dyn Transport,
    filename: &str,
) -> Result<Option<chrono::DateTime<chrono::Utc>>, FtpError> {
    validate_ftp_input(filename)?;
    send_cmd(t, &format!("MDTM {}", filename))?;
    let resp = read_response(t)?;

    if resp.is_positive_completion {
        let ts = resp.text.trim();
        parse_ftp_timestamp(ts)
            .map(Some)
            .ok_or_else(|| FtpError::ParseError(format!("cannot parse MDTM response: {}", ts)))
    } else if resp.code == 550 {
        Err(FtpError::FileNotFound(format!("MDTM {}", filename)))
    } else {
        Ok(None)
    }
}

/// Set the restart position for the next transfer (REST).
pub fn rest(t: &mut dyn Transport, position: u64) -> Result<FtpResponse, FtpError> {
    send_cmd(t, &format!("REST {}", position))?;
    let resp = read_response(t)?;
    if resp.is_positive_intermediate {
        Ok(resp)
    } else {
        Err(command_failed(&resp))
    }
}

/// Keep-alive NOOP.
pub fn noop(t: &mut dyn Transport) -> Result<FtpResponse, FtpError> {
    send_cmd(t, "NOOP")?;
    read_response(t)
}

/// Query the server's system type (SYST).
pub fn syst(t: &mut dyn Transport) -> Result<String, FtpError> {
    send_cmd(t, "SYST")?;
    let resp = read_response(t)?;
    if resp.is_positive_completion {
        Ok(resp.text)
    } else {
        Err(command_failed(&resp))
    }
}

/// Query supported extensions (FEAT).
pub fn feat(t: &mut dyn Transport) -> Result<Vec<String>, FtpError> {
    send_cmd(t, "FEAT")?;
    let resp = read_response(t)?;
    if resp.is_positive_completion {
        Ok(resp.lines)
    } else {
        Err(command_failed(&resp))
    }
}

/// Create a directory (MKD).
pub fn mkdir(t: &mut dyn Transport, dirname: &str) -> Result<FtpResponse, FtpError> {
    validate_ftp_input(dirname)?;
    send_cmd(t, &format!("MKD {}", dirname))?;
    let resp = read_response(t)?;
    if resp.is_positive_completion {
        Ok(resp)
    } else {
        Err(command_failed(&resp))
    }
}

/// Remove a directory (RMD).
pub fn rmdir(t: &mut dyn Transport, dirname: &str) -> Result<FtpResponse, FtpError> {
    validate_ftp_input(dirname)?;
    send_cmd(t, &format!("RMD {}", dirname))?;
    let resp = read_response(t)?;
    if resp.is_positive_completion {
        Ok(resp)
    } else {
        Err(command_failed(&resp))
    }
}

/// Delete a file (DELE).
pub fn delete(t: &mut dyn Transport, filename: &str) -> Result<FtpResponse, FtpError> {
    validate_ftp_input(filename)?;
    send_cmd(t, &format!("DELE {}", filename))?;
    let resp = read_response(t)?;
    if resp.is_positive_completion {
        Ok(resp)
    } else {
        Err(command_failed(&resp))
    }
}

/// Rename a file or directory (RNFR/RNTO).
pub fn rename(t: &mut dyn Transport, from: &str, to: &str) -> Result<FtpResponse, FtpError> {
    validate_ftp_input(from)?;
    validate_ftp_input(to)?;

    send_cmd(t, &format!("RNFR {}", from))?;
    let resp = read_response(t)?;
    if !resp.is_positive_intermediate {
        return Err(command_failed(&resp));
    }

    send_cmd(t, &format!("RNTO {}", to))?;
    let resp = read_response(t)?;
    if resp.is_positive_completion {
        Ok(resp)
    } else {
        Err(command_failed(&resp))
    }
}

fn command_failed(resp: &FtpResponse) -> FtpError {
    FtpError::CommandFailed {
        code: resp.code,
        message: resp.text.clone(),
    }
}
