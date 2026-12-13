// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Feature-gated Sieve extension modules.

#[cfg(feature = "ext-body")]
pub(crate) mod body;
#[cfg(feature = "ext-copy")]
pub(crate) mod copy;
#[cfg(feature = "ext-date")]
pub(crate) mod date;
#[cfg(feature = "ext-ihave")]
pub(crate) mod ihave;
#[cfg(feature = "ext-regex")]
pub(crate) mod regex;
#[cfg(feature = "ext-relational")]
pub(crate) mod relational;
#[cfg(feature = "ext-spam-virus")]
pub(crate) mod spam_virus;
#[cfg(feature = "ext-subaddress")]
pub(crate) mod subaddress;
#[cfg(feature = "ext-variables")]
pub(crate) mod variables;
