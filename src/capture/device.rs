use crate::error::YeyoError;
use pcap::{ConnectionStatus, Device};
use std::fmt;

const WAN_MINIPORT: &str = "WAN Miniport";

/// A capture interface as listed by `-D`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    /// Name used with `-i`, e.g. `en0`.
    pub name: String,
    /// Description from libpcap, if it has one.
    pub description: Option<String>,
    /// Status labels such as `Up`, `Running`, `Wireless` and `Connected`.
    pub labels: Vec<&'static str>,
    /// Whether this is the interface picked when `-i` is not given.
    pub default: bool,
}

impl fmt::Display for Interface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)?;
        if let Some(desc) = &self.description {
            write!(f, " ({desc})")?;
        }
        if !self.labels.is_empty() {
            write!(f, " [{}]", self.labels.join(", "))?;
        }
        if self.default {
            f.write_str(" (default)")?;
        }
        Ok(())
    }
}

/// Returns the named device, or the first usable one when `name` is `None`.
///
/// # Errors
///
/// [`YeyoError::NoDevice`] if no interface is up and connected, or a capture
/// error if libpcap can't list devices.
pub fn device(name: Option<&str>) -> Result<Device, YeyoError> {
    match name {
        Some(name) => Ok(Device::from(name)),
        None => first_connected(Device::list()?),
    }
}

/// Picks the first device that is up, running, connected, not loopback and not
/// a Windows WAN Miniport adapter.
///
/// # Errors
///
/// [`YeyoError::NoDevice`] if none qualifies.
pub fn first_connected(devices: Vec<Device>) -> Result<Device, YeyoError> {
    devices
        .into_iter()
        .find(is_usable)
        .ok_or(YeyoError::NoDevice)
}

/// Lists every capture interface, marking the default one.
///
/// # Errors
///
/// A capture error if libpcap can't list devices.
pub fn interfaces() -> Result<Vec<Interface>, YeyoError> {
    Ok(describe(Device::list()?))
}

/// Turns libpcap devices into [`Interface`] rows, marking the one [`first_connected`] would pick.
pub fn describe(devices: Vec<Device>) -> Vec<Interface> {
    let default = devices.iter().position(is_usable);
    devices
        .into_iter()
        .enumerate()
        .map(|(i, d)| {
            let labels = labels(&d);
            Interface {
                name: d.name,
                description: d.desc,
                labels,
                default: Some(i) == default,
            }
        })
        .collect()
}

// The first interface that is up and connected, like tcpdump's default pick.
fn is_usable(d: &Device) -> bool {
    d.flags.is_up()
        && d.flags.is_running()
        && !d.flags.is_loopback()
        && d.flags.connection_status == ConnectionStatus::Connected
        && !is_wan_miniport(d)
}

// Windows lists its internal WAN Miniport adapters as up and connected, often
// first, but they carry no real traffic.
fn is_wan_miniport(d: &Device) -> bool {
    d.desc.as_deref().is_some_and(|desc| {
        desc.get(..WAN_MINIPORT.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(WAN_MINIPORT))
    })
}

fn labels(d: &Device) -> Vec<&'static str> {
    let wireless = d.flags.is_wireless();
    let mut labels = Vec::new();
    if d.flags.is_up() {
        labels.push("Up");
    }
    if d.flags.is_running() {
        labels.push("Running");
    }
    if wireless {
        labels.push("Wireless");
    }
    if d.flags.is_loopback() {
        labels.push("Loopback");
    }
    match d.flags.connection_status {
        ConnectionStatus::Connected if wireless => labels.push("Associated"),
        ConnectionStatus::Connected => labels.push("Connected"),
        ConnectionStatus::Disconnected if wireless => labels.push("Not associated"),
        ConnectionStatus::Disconnected => labels.push("Disconnected"),
        ConnectionStatus::Unknown | ConnectionStatus::NotApplicable => {}
    }
    labels
}
