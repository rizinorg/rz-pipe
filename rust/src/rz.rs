// Copyright (c) 2015, The Radare Project. All rights reserved.
// See the COPYING file at the top-level directory of this distribution.
// Licensed under the BSD 3-Clause License:
// <http://opensource.org/licenses/BSD-3-Clause>
// This file may not be copied, modified, or distributed
// except according to those terms.

//! Few functions for initialization, communication and termination of rizin.

use std::option::Option;

use serde_json::Value;

use crate::errors::RzInitError;
use crate::rzpipe::RzPipe;

pub struct Rz {
    pipe: RzPipe,
    readin: String,
}

impl Default for Rz {
    fn default() -> Rz {
        Rz::new::<&str>(None).unwrap_or(Rz {
            pipe: RzPipe::None,
            readin: "".to_owned(),
        })
    }
}

// fn send and recv allow users to send their own commands,
// i.e. The ones that are not currently abstracted by the Rizin API.
// Ideally, all commonly used commands must be supported for easier use.
impl Rz {
    pub fn new<T: AsRef<str>>(path: Option<T>) -> Result<Rz, RzInitError> {
        if path.is_none() && !Rz::in_session() {
            return Err(RzInitError::NoSessionOpenError);
        }

        let pipe = open_pipe!(path.as_ref());
        match pipe {
            // This means that path is `Some` or we have an open session.
            Ok(pipe) => Ok(Rz {
                pipe,
                readin: String::new(),
            }),
            Err(_) => Err(RzInitError::PathNotResolvableError),
        }
    }

    pub fn in_session() -> bool {
        RzPipe::in_session().is_some()
    }

    pub fn from(rzp: RzPipe) -> Rz {
        Rz {
            pipe: rzp,
            readin: String::new(),
        }
    }

    pub fn close(&mut self) {
        self.send("q!");
    }

    pub fn send(&mut self, cmd: &str) {
        self.readin = self.pipe.cmd(cmd).unwrap();
    }

    pub fn recv(&mut self) -> String {
        let res = self.readin.clone();
        self.flush();
        res
    }

    pub fn recv_json(&mut self) -> Result<Value, serde_json::Error> {
        let mut res = self.recv().replace('\n', "");
        if res.is_empty() {
            res = "{}".to_owned();
        }

        serde_json::from_str(&res)
    }

    pub fn flush(&mut self) {
        self.readin = String::from("");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rz_default() {
        let mut rz = Rz::default();
        assert_eq!(rz.recv(), "");
    }

    #[test]
    fn test_rz_new_no_session() {
        if !Rz::in_session() {
            let res = Rz::new::<&str>(None);
            assert_eq!(res.err(), Some(RzInitError::NoSessionOpenError));
        }
    }

    #[test]
    fn test_rz_new_invalid_path() {
        let res = Rz::new(Some("non_existent_binary_xyz_12345"));
        assert_eq!(res.err(), Some(RzInitError::PathNotResolvableError));
    }

    #[test]
    fn test_rz_from() {
        let mut rz = Rz::from(RzPipe::None);
        assert_eq!(rz.recv(), "");
    }

    #[test]
    fn test_recv_json_empty() {
        let mut rz = Rz::from(RzPipe::None);
        let val = rz.recv_json();
        assert!(val.is_ok());
        assert_eq!(val.unwrap(), serde_json::json!({}));
    }

    #[test]
    fn test_recv_json_valid() {
        let mut rz = Rz::from(RzPipe::None);
        rz.readin = r#"{"arch": "x86", "bits": 64}"#.to_string();
        let val = rz
            .recv_json()
            .expect("Valid JSON should parse successfully");
        assert_eq!(val["arch"], "x86");
        assert_eq!(val["bits"], 64);
        assert_eq!(rz.readin, "");
    }

    #[test]
    fn test_recv_json_invalid() {
        let mut rz = Rz::from(RzPipe::None);
        rz.readin = "malformed: not json {".to_string();
        let res = rz.recv_json();
        assert!(
            res.is_err(),
            "Invalid JSON must return an error without panicking"
        );
    }

    #[test]
    fn test_flush() {
        let mut rz = Rz::from(RzPipe::None);
        rz.readin = "some data".to_string();
        rz.flush();
        assert_eq!(rz.readin, "");
    }
}
