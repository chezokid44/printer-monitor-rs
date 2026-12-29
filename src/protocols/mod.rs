//! Hand-written protocol implementations: no `snmp`/`pysnmp`-equivalent or
//! `ipp`/`pyipp`-equivalent wrapper crate for either protocol. See each
//! submodule's doc comment and the crate README for what's hand-rolled
//! versus backed by a general-purpose crypto crate.

pub mod ber;
pub mod connectivity;
pub mod ipp;
pub mod oids;
pub mod snmp;
