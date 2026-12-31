//! FORGE domain core. Pure logic, no I/O: everything here is unit-tested and
//! reused by the server (API, workers) and by the test suite.

pub mod access;
pub mod adapters;
pub mod ares;
pub mod capability;
pub mod controls;
pub mod diff;
pub mod lifecycle;
pub mod metrics;
pub mod mitigation;
pub mod package;
pub mod pcap;
pub mod pdf;
pub mod redact;
pub mod scope;
pub mod secretbox;
pub mod signature;
