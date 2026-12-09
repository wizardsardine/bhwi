use core::fmt;
use std::rc::Rc;
use std::sync::Arc;

use async_trait::async_trait;
use bhwi::bitcoin::{Network, bip32::Fingerprint};
use bhwi::common::{self, ErrorKind};
#[cfg(any(feature = "trezor", feature = "keepkey"))]
use bhwi::passphrase::HostPassphrase;

use crate::{
    DeviceContext, ErrorKindOf, HWIDevice, HWIDeviceError, Info, RestoreOptions, SetupOptions,
};

/// A supported hardware-wallet family, independent of enabled backend features.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum DeviceType {
    /// A BitBox02.
    BitBox02,
    /// A Coldcard.
    Coldcard,
    /// A Blockstream Jade.
    Jade,
    /// A KeepKey.
    KeepKey,
    /// A Ledger running the Bitcoin application.
    Ledger,
    /// A Specter-DIY.
    Specter,
    /// A Trezor.
    Trezor,
}

impl DeviceType {
    /// All recognized wallet families, including backends not compiled in.
    pub const ALL: [DeviceType; 7] = [
        DeviceType::BitBox02,
        DeviceType::Coldcard,
        DeviceType::Jade,
        DeviceType::KeepKey,
        DeviceType::Ledger,
        DeviceType::Specter,
        DeviceType::Trezor,
    ];

    /// Returns the lowercase device-family identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            DeviceType::BitBox02 => "bitbox02",
            DeviceType::Coldcard => "coldcard",
            DeviceType::Jade => "jade",
            DeviceType::KeepKey => "keepkey",
            DeviceType::Ledger => "ledger",
            DeviceType::Specter => "specter",
            DeviceType::Trezor => "trezor",
        }
    }
}

impl fmt::Display for DeviceType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Returns whether the family accepts multisig descriptors directly at display time.
pub fn supports_multisig_display_address(device_type: DeviceType) -> bool {
    matches!(
        device_type,
        DeviceType::Coldcard | DeviceType::Jade | DeviceType::KeepKey | DeviceType::Trezor
    )
}

/// Returns the known Taproot-signing capability for a family and model string.
pub fn can_sign_taproot(device_type: DeviceType, model: &str) -> bool {
    match device_type {
        DeviceType::BitBox02 => false,
        DeviceType::Ledger => true,
        DeviceType::Jade => false,
        DeviceType::KeepKey => false,
        DeviceType::Coldcard => model.contains("edge"),
        DeviceType::Specter => false,
        DeviceType::Trezor => model != "trezor_one",
    }
}

/// Returns whether the family reports the management metadata used by discovery.
pub fn reports_device_info(device_type: DeviceType) -> bool {
    matches!(device_type, DeviceType::KeepKey | DeviceType::Trezor)
}

/// These take setup, restore, wipe and passphrase toggling from the host.
pub fn supports_device_management(device_type: DeviceType) -> bool {
    matches!(
        device_type,
        DeviceType::BitBox02 | DeviceType::KeepKey | DeviceType::Trezor
    )
}

/// Filters discovery candidates and optionally selects a wallet by fingerprint.
#[derive(Debug, Clone)]
pub struct DeviceSelector {
    /// The network used when opening a device and running its unlock handshake.
    pub network: Network,
    /// A wallet fingerprint to query after the unlock handshake; `None` accepts any.
    pub fingerprint: Option<Fingerprint>,
    /// A device-family filter; `None` accepts any family.
    pub device_type: Option<DeviceType>,
    /// An exact discovery-path filter; `None` accepts any path.
    pub device_path: Option<String>,
    /// Whether discovery should include emulator candidates.
    pub include_emulators: bool,
    /// An optional host passphrase, supported only by Trezor and KeepKey.
    #[cfg(any(feature = "trezor", feature = "keepkey"))]
    pub passphrase: Option<HostPassphrase>,
}

impl Default for DeviceSelector {
    fn default() -> Self {
        Self {
            network: Network::Bitcoin,
            fingerprint: None,
            device_type: None,
            device_path: None,
            include_emulators: false,
            #[cfg(any(feature = "trezor", feature = "keepkey"))]
            passphrase: None,
        }
    }
}

impl DeviceSelector {
    /// Returns whether the family and path match, without probing a fingerprint.
    ///
    /// This does not check emulator inclusion, the network, or the passphrase.
    pub fn matches(&self, device_type: DeviceType, path: &str) -> bool {
        self.device_type.is_none_or(|target| target == device_type)
            && self
                .device_path
                .as_ref()
                .is_none_or(|target| target == path)
    }
}

/// A callback that presents a BitBox02 pairing code to the user.
pub type PairingCodePrompt = Arc<dyn Fn(&str) + Send + Sync>;

/// Asks the user for a locked Trezor's or KeepKey's PIN during device selection.
#[cfg(any(feature = "trezor", feature = "keepkey"))]
#[async_trait(?Send)]
pub trait PinPrompt {
    /// Positions on the device's scrambled keypad, not the PIN digits themselves.
    async fn request_pin(&self) -> Result<String, HWIDeviceError>;
}

/// A shared PIN prompt.
#[cfg(any(feature = "trezor", feature = "keepkey"))]
pub type PinPrompter = Rc<dyn PinPrompt>;

/// A device found on a bus but not yet opened.
#[derive(Debug, Clone)]
pub struct DeviceCandidate {
    /// The device family.
    pub device_type: DeviceType,
    /// The discovery source's display name.
    pub name: String,
    /// The discovery source's model identifier.
    pub model: String,
    /// The source-specific path used to open this candidate.
    pub path: String,
    /// Whether this candidate represents an emulator.
    pub is_emulated: bool,
}

/// Creates host-input handlers before a device is boxed, including mid-command prompts.
pub type HostInteractionFactory = Rc<dyn Fn() -> Box<dyn crate::HostInteraction>>;

/// Discovers and opens devices using source-specific I/O.
///
/// Futures need not be `Send`; implementations choose their I/O runtime.
#[async_trait(?Send)]
pub trait DeviceSource {
    /// A discovery or device-opening failure.
    type Error: std::error::Error + ErrorKindOf + 'static;

    /// Lists matching candidates, potentially probing emulators with I/O.
    async fn list(&self, selector: &DeviceSelector) -> Result<Vec<DeviceCandidate>, Self::Error>;

    /// Opens a candidate and attaches the supplied pairing and host-input callbacks.
    ///
    /// Opening may perform I/O, but does not by itself promise an unlocked wallet.
    async fn open(
        &self,
        candidate: &DeviceCandidate,
        selector: &DeviceSelector,
        pairing_code: Option<&PairingCodePrompt>,
        host_interaction: Option<&HostInteractionFactory>,
    ) -> Result<Device, Self::Error>;
}

/// A discovery, opening, or wallet-selection failure.
#[derive(Debug, thiserror::Error)]
pub enum SelectError<E> {
    /// The source could not list candidates.
    #[error(transparent)]
    Source(
        /// The source error.
        E,
    ),

    /// A wallet operation failed or was cancelled.
    #[error(transparent)]
    Device(
        /// The wallet-operation error.
        #[from]
        HWIDeviceError,
    ),

    /// Candidates were found but none could be used.
    #[error(transparent)]
    NoUsableDevice(
        /// The rejected candidates and their errors.
        #[from]
        NoUsableDevice,
    ),

    /// A host passphrase was supplied for a BitBox02.
    #[cfg(feature = "bitbox")]
    #[error("{}", crate::bitbox::HOST_PASSPHRASE_REJECTED)]
    HostPassphraseRejected,
}

/// Discovers, opens, and selects wallets through a [`DeviceSource`].
pub struct DeviceManager<S> {
    /// The discovery filters and wallet-selection requirements.
    pub selector: DeviceSelector,
    source: S,
    pairing_code: Option<PairingCodePrompt>,
    host_interaction: Option<HostInteractionFactory>,
    #[cfg(any(feature = "trezor", feature = "keepkey"))]
    pin: Option<PinPrompter>,
}

impl<S: DeviceSource> DeviceManager<S> {
    /// Creates a manager with no pairing or host-input callbacks.
    pub fn new(source: S, selector: DeviceSelector) -> Self {
        Self {
            selector,
            source,
            pairing_code: None,
            host_interaction: None,
            #[cfg(any(feature = "trezor", feature = "keepkey"))]
            pin: None,
        }
    }

    /// Sets the callback used to present BitBox02 pairing codes.
    pub fn with_pairing_code_prompt(mut self, prompt: PairingCodePrompt) -> Self {
        self.pairing_code = Some(prompt);
        self
    }

    /// Sets the factory used to attach host-input handlers to opened devices.
    pub fn with_host_interaction(mut self, factory: HostInteractionFactory) -> Self {
        self.host_interaction = Some(factory);
        self
    }

    /// Sets the prompt that unlocks a locked Trezor or KeepKey during selection.
    #[cfg(any(feature = "trezor", feature = "keepkey"))]
    pub fn with_pin_prompt(mut self, prompt: PinPrompter) -> Self {
        self.pin = Some(prompt);
        self
    }

    /// Lists candidates using the selector, potentially probing emulators.
    pub async fn list(&self) -> Result<Vec<DeviceCandidate>, S::Error> {
        self.source.list(&self.selector).await
    }

    /// Opens a candidate using the selector and configured callbacks.
    pub async fn open(&self, candidate: &DeviceCandidate) -> Result<Device, S::Error> {
        self.source
            .open(
                candidate,
                &self.selector,
                self.pairing_code.as_ref(),
                self.host_interaction.as_ref(),
            )
            .await
    }

    /// Opens listed candidates without additional unlock or metadata requests.
    ///
    /// Source-specific opening may still send wallet commands, such as native
    /// Specter's fingerprint probe. Opening errors are collected in
    /// [`DeviceScan::skipped`].
    pub async fn enumerate(&self) -> Result<DeviceScan, S::Error> {
        let mut scan = DeviceScan::default();
        for candidate in self.list().await? {
            match self.open(&candidate).await {
                Ok(device) => scan.devices.push(device),
                Err(err) => scan.skipped.push(unopened_candidate(&candidate, &err)),
            }
        }
        Ok(scan)
    }

    /// Opens candidates and runs their unlock handshake until the optional fingerprint matches.
    ///
    /// Successful Trezor or KeepKey initialization can leave the wallet PIN-locked.
    /// A common [`bhwi::common::ErrorKind::UserCancelled`] from unlock or fingerprint
    /// queries aborts selection. Without a fingerprint filter, any unlock failure
    /// is returned rather than silently selecting another wallet. Other failures
    /// are collected as skipped devices. Trezor and KeepKey device-side cancellations
    /// become authentication refusals and may be skipped when filtering by fingerprint.
    pub async fn select(
        &self,
    ) -> Result<(Option<Device>, Vec<SkippedDevice>), SelectError<S::Error>> {
        let (device, skipped) = self.select_reserved(|_| Some(())).await?;
        Ok((device.map(|(device, ())| device), skipped))
    }

    /// Offers each candidate to `reserve` before opening it, so a device someone
    /// else holds is never contacted.
    pub async fn select_reserved<R>(
        &self,
        reserve: impl Fn(&str) -> Option<R>,
    ) -> Result<(Option<(Device, R)>, Vec<SkippedDevice>), SelectError<S::Error>> {
        let (device, skipped) = self.select_once(&reserve).await?;
        if device.is_some() {
            return Ok((device, skipped));
        }
        #[cfg(any(feature = "trezor", feature = "keepkey"))]
        return self.unlock_locked_wallets(skipped, &reserve).await;
        #[cfg(not(any(feature = "trezor", feature = "keepkey")))]
        Ok((device, skipped))
    }

    /// A locked Trezor or KeepKey cannot report its fingerprint, so each one is
    /// unlocked in turn until one matches.
    #[cfg(any(feature = "trezor", feature = "keepkey"))]
    async fn unlock_locked_wallets<R>(
        &self,
        mut skipped: Vec<SkippedDevice>,
        reserve: &impl Fn(&str) -> Option<R>,
    ) -> Result<(Option<(Device, R)>, Vec<SkippedDevice>), SelectError<S::Error>> {
        let (Some(prompt), Some(wanted)) = (self.pin.as_ref(), self.selector.fingerprint) else {
            return Ok((None, skipped));
        };
        let locked: Vec<String> = skipped
            .iter()
            .filter(|entry| {
                matches!(entry.device_type, DeviceType::Trezor | DeviceType::KeepKey)
                    && entry.error.kind() == ErrorKind::Locked
                    && entry.error.device_code().is_none()
            })
            .map(|entry| entry.path.clone())
            .collect();
        if locked.is_empty() {
            return Ok((None, skipped));
        }

        // Listing sends nothing, so the keypad on screen survives.
        let candidates = self.list().await.map_err(SelectError::Source)?;
        for path in locked {
            let Some(candidate) = candidates.iter().find(|candidate| candidate.path == path) else {
                continue;
            };
            let Some(reservation) = reserve(&candidate.path) else {
                continue;
            };
            let Ok(mut device) = self.open(candidate).await else {
                continue;
            };
            enter_pin(prompt, &mut device).await?;
            skipped.retain(|entry| entry.path != path);
            let unlocked = async {
                device.device().unlock(self.selector.network).await?;
                device.fingerprint().await
            }
            .await;
            match unlocked {
                Ok(found) if found == wanted => return Ok((Some((device, reservation)), skipped)),
                Ok(_) => {}
                Err(err) if err.kind() == Some(ErrorKind::UserCancelled) => return Err(err.into()),
                Err(err) => skipped.push(skipped_candidate(candidate, &err)),
            }
        }
        Ok((None, skipped))
    }

    #[cfg(any(feature = "trezor", feature = "keepkey"))]
    async fn unlock_with_pin(&self, device: &mut Device) -> Result<(), HWIDeviceError> {
        let Some(prompt) = self.pin.as_ref() else {
            return Ok(());
        };
        let device_type = device.device_type();
        if device_type != DeviceType::Trezor && device_type != DeviceType::KeepKey {
            return Ok(());
        }
        if device.device().get_info().await?.needs_pin_sent != Some(true) {
            return Ok(());
        }
        enter_pin(prompt, device).await
    }

    async fn select_once<R>(
        &self,
        reserve: &impl Fn(&str) -> Option<R>,
    ) -> Result<(Option<(Device, R)>, Vec<SkippedDevice>), SelectError<S::Error>> {
        let candidates = self.list().await.map_err(SelectError::Source)?;
        let mut skipped = Vec::new();
        let mut target_dev = None;
        for candidate in candidates {
            let Some(reservation) = reserve(&candidate.path) else {
                skipped.push(skipped_candidate(&candidate, &device_in_use()));
                continue;
            };
            let mut d = match self.open(&candidate).await {
                Ok(device) => device,
                Err(err) => {
                    skipped.push(unopened_candidate(&candidate, &err));
                    continue;
                }
            };

            if let Err(err) = d.device().unlock(self.selector.network).await {
                // Without a fingerprint, skipping would hand back the next wallet instead.
                if err.kind() == Some(ErrorKind::UserCancelled)
                    || self.selector.fingerprint.is_none()
                {
                    return Err(err.into());
                }
                skipped.push(skipped_candidate(&candidate, &err));
                continue;
            }

            let Some(fingerprint) = self.selector.fingerprint else {
                // A locked wallet would otherwise fail only on its first command.
                #[cfg(any(feature = "trezor", feature = "keepkey"))]
                self.unlock_with_pin(&mut d).await?;
                target_dev = Some((d, reservation));
                break;
            };
            match d.fingerprint().await {
                Ok(found) if found == fingerprint => {
                    target_dev = Some((d, reservation));
                    break;
                }
                Ok(_) => {}
                Err(err) => {
                    if err.kind() == Some(ErrorKind::UserCancelled) {
                        return Err(err.into());
                    }
                    skipped.push(skipped_candidate(&candidate, &err));
                }
            }
        }
        let Some((dev, reservation)) = target_dev else {
            return Ok((None, skipped));
        };
        #[cfg(all(feature = "bitbox", any(feature = "trezor", feature = "keepkey")))]
        if self.selector.passphrase.is_some() && dev.device_type() == DeviceType::BitBox02 {
            return Err(SelectError::HostPassphraseRejected);
        }
        Ok((Some((dev, reservation)), skipped))
    }

    /// Opens and probes candidates, caching information and initialized-wallet fingerprints.
    ///
    /// A common [`bhwi::common::ErrorKind::UserCancelled`] from unlock or probe commands
    /// aborts the scan. Other per-device failures, including Trezor and KeepKey
    /// device-side cancellations mapped to authentication refusals, are collected
    /// as skipped devices.
    pub async fn scan(&self) -> Result<DeviceScan, SelectError<S::Error>> {
        Ok(self.scan_reserved(|_| Some(())).await?.0)
    }

    /// The reservations come back with the scan because its devices are open
    /// and must stay claimed for as long as the caller holds them.
    pub async fn scan_reserved<R>(
        &self,
        reserve: impl Fn(&str) -> Option<R>,
    ) -> Result<(DeviceScan, Vec<R>), SelectError<S::Error>> {
        let candidates = self.list().await.map_err(SelectError::Source)?;
        let mut scan = DeviceScan::default();
        let mut reservations = Vec::new();
        for candidate in candidates {
            let Some(reservation) = reserve(&candidate.path) else {
                scan.skipped
                    .push(skipped_candidate(&candidate, &device_in_use()));
                continue;
            };
            let mut device = match self.open(&candidate).await {
                Ok(device) => device,
                Err(err) => {
                    scan.skipped.push(unopened_candidate(&candidate, &err));
                    continue;
                }
            };
            match probe(&mut device, self.selector.network).await {
                Ok(()) => {
                    scan.devices.push(device);
                    reservations.push(reservation);
                }
                Err(err) if err.kind() == Some(ErrorKind::UserCancelled) => return Err(err.into()),
                Err(err) => scan.skipped.push(skipped_candidate(&candidate, &err)),
            }
        }
        Ok((scan, reservations))
    }

    /// Selects a wallet, returning an error if all candidates were skipped.
    ///
    /// With no fingerprint filter, the first successful unlock handshake is accepted;
    /// Trezor and KeepKey may still require a PIN. Uses the rules of [`Self::select`].
    pub async fn get_device_with_fingerprint(
        &self,
    ) -> Result<Option<Device>, SelectError<S::Error>> {
        let (device, skipped) = self.select().await?;
        match device {
            Some(device) => Ok(Some(device)),
            None => Ok(no_device(skipped)?),
        }
    }

    /// Returns the first usable candidate from [`Self::enumerate`].
    ///
    /// The manager makes no additional unlock or metadata request. Discovery and
    /// source-specific opening may still perform protocol I/O, including native
    /// Specter's fingerprint probe.
    pub async fn get_device_without_contacting(
        &self,
    ) -> Result<Option<Device>, SelectError<S::Error>> {
        let scan = self.enumerate().await.map_err(SelectError::Source)?;
        match scan.devices.into_iter().next() {
            Some(device) => Ok(Some(device)),
            None => Ok(no_device(scan.skipped)?),
        }
    }
}

/// A scan in which every candidate was rejected.
#[derive(Debug)]
pub struct NoUsableDevice {
    /// The rejected candidates and their classified errors.
    pub skipped: Vec<SkippedDevice>,
}

impl fmt::Display for NoUsableDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reasons = self
            .skipped
            .iter()
            .map(|s| format!("{} at {}: {}", s.device_type, s.path, s.error))
            .collect::<Vec<_>>()
            .join("; ");
        write!(f, "no usable device found, could not open: {reasons}")
    }
}

impl std::error::Error for NoUsableDevice {}

fn skipped_candidate(
    candidate: &DeviceCandidate,
    error: &(dyn std::error::Error + 'static),
) -> SkippedDevice {
    SkippedDevice::new(
        candidate.device_type,
        &candidate.model,
        &candidate.path,
        error,
    )
}

fn device_in_use() -> common::Error {
    common::Error::new(ErrorKind::Busy, "the device is held by another caller")
}

fn unopened_candidate<E>(candidate: &DeviceCandidate, error: &E) -> SkippedDevice
where
    E: std::error::Error + ErrorKindOf + 'static,
{
    SkippedDevice {
        device_type: candidate.device_type,
        model: candidate.model.clone(),
        path: candidate.path.clone(),
        error: classify(error, Some(error.error_kind())),
    }
}

async fn probe(device: &mut Device, network: Network) -> Result<(), HWIDeviceError> {
    // XXX: Coldcard always needs unlocking
    device.device().unlock(network).await?;
    let info = device.info().await?;
    if info.initialized != Some(false) {
        device.fingerprint().await?;
    }
    Ok(())
}

#[cfg(any(feature = "trezor", feature = "keepkey"))]
fn pin_error(message: &str) -> HWIDeviceError {
    HWIDeviceError::new(common::Error::new(ErrorKind::InvalidInput, message))
}

#[cfg(any(feature = "trezor", feature = "keepkey"))]
async fn enter_pin(prompt: &PinPrompter, device: &mut Device) -> Result<(), HWIDeviceError> {
    if !device.device().prompt_pin().await? {
        return Err(pin_error("the device did not ask for a PIN"));
    }
    let positions = prompt.request_pin().await?;
    let context = match device.device_type() {
        #[cfg(feature = "trezor")]
        DeviceType::Trezor => crate::management::trezor_pin_context(
            bhwi::trezor::HostPin::new(positions).map_err(|err| pin_error(&err.to_string()))?,
        ),
        #[cfg(feature = "keepkey")]
        DeviceType::KeepKey => crate::management::keepkey_pin_context(
            bhwi::keepkey::HostPin::new(positions).map_err(|err| pin_error(&err.to_string()))?,
        ),
        _ => return Err(pin_error("this device does not take a PIN from the host")),
    };
    if !device.device().send_pin(Some(context)).await? {
        return Err(pin_error("the device rejected the PIN"));
    }
    Ok(())
}

/// Returns `None` for an empty scan or an error containing rejected candidates.
pub fn no_device(skipped: Vec<SkippedDevice>) -> Result<Option<Device>, NoUsableDevice> {
    if skipped.is_empty() {
        return Ok(None);
    }
    Err(NoUsableDevice { skipped })
}

/// Returns whether an error chain contains a common user-cancellation error.
pub fn is_user_cancelled(err: &(dyn std::error::Error + 'static)) -> bool {
    classify_error(err).kind() == ErrorKind::UserCancelled
}

/// Classifies an error chain into a common error, keeping its kind, code, and message.
pub fn classify_error(err: &(dyn std::error::Error + 'static)) -> common::Error {
    classify(err, None)
}

fn classify(err: &(dyn std::error::Error + 'static), kind: Option<ErrorKind>) -> common::Error {
    let message = err.to_string();
    let mut kind = kind;
    let mut source = Some(err);
    while let Some(current) = source {
        if let Some(error) = current.downcast_ref::<common::Error>() {
            return reworded(error, message);
        }
        kind = kind.or_else(|| {
            current
                .downcast_ref::<HWIDeviceError>()
                .and_then(HWIDeviceError::kind)
        });
        source = current.source();
    }
    common::Error::new(kind.unwrap_or(ErrorKind::Other), message)
}

fn reworded(error: &common::Error, message: String) -> common::Error {
    if error.to_string() == message {
        return error.clone();
    }
    let inner = error.to_string();
    let message = if message.contains(&inner) {
        message
            .replace(&inner, error.message())
            .trim_end_matches(": ")
            .to_owned()
    } else if message.contains(error.message()) {
        message
    } else {
        format!("{message}: {}", error.message())
    };
    let mut outer = common::Error::new(error.kind(), message);
    if let Some(code) = error.device_code() {
        outer = outer.with_device_code(code);
    }
    if let Some(data) = error.data() {
        outer = outer.with_data(data.to_vec());
    }
    outer
}

/// A candidate rejected during opening, selection, or probing.
#[derive(Debug, Clone)]
pub struct SkippedDevice {
    /// The rejected device family.
    pub device_type: DeviceType,
    /// The discovery model identifier.
    pub model: String,
    /// The discovery path.
    pub path: String,
    /// The classified error.
    pub error: common::Error,
}

/// A successfully opened device or a rejected candidate.
pub enum ScanEntry {
    /// An opened device.
    Found(
        /// The opened device.
        Device,
    ),
    /// A rejected candidate.
    Skipped(
        /// The candidate and its classified error.
        SkippedDevice,
    ),
}

impl SkippedDevice {
    /// Creates a rejected-candidate record by classifying an error.
    pub fn new(
        device_type: DeviceType,
        model: impl Into<String>,
        path: impl Into<String>,
        error: &(dyn std::error::Error + 'static),
    ) -> Self {
        Self {
            device_type,
            model: model.into(),
            path: path.into(),
            error: classify_error(error),
        }
    }
}

impl ScanEntry {
    /// Creates a skipped scan entry from candidate metadata and an error.
    pub fn skipped(
        device_type: DeviceType,
        model: impl Into<String>,
        path: impl Into<String>,
        error: &(dyn std::error::Error + 'static),
    ) -> Self {
        Self::Skipped(SkippedDevice::new(device_type, model, path, error))
    }
}

/// Opened devices and rejected candidates collected by a scan.
#[derive(Default)]
pub struct DeviceScan {
    /// Successfully opened devices; metadata availability depends on the scan operation.
    pub devices: Vec<Device>,
    /// Candidates rejected during the scan.
    pub skipped: Vec<SkippedDevice>,
}

impl Extend<ScanEntry> for DeviceScan {
    fn extend<I: IntoIterator<Item = ScanEntry>>(&mut self, iter: I) {
        for entry in iter {
            match entry {
                ScanEntry::Found(device) => self.devices.push(device),
                ScanEntry::Skipped(skipped) => self.skipped.push(skipped),
            }
        }
    }
}

/// A requested network absent from the device's nonempty reported network list.
#[derive(Debug, Clone)]
pub struct NetworkMismatch {
    /// The requested network.
    pub expected: Network,
    /// The networks reported by the device.
    pub reported: Vec<Network>,
}

/// Formats network names as a comma-separated string.
pub fn networks_string(networks: &[Network]) -> String {
    networks
        .iter()
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// An opened wallet with discovery metadata and cached successful query results.
///
/// Cached information and fingerprints are not automatically invalidated when
/// callers change the wallet or session through [`Self::device`].
pub struct Device {
    name: String,
    device_type: DeviceType,
    path: String,
    model: String,
    device: Box<dyn HWIDevice>,
    is_emulated: bool,
    fingerprint: Option<Fingerprint>,
    info: Option<Info>,
}

impl Device {
    /// Wraps an opened wallet with discovery metadata and empty query caches.
    pub fn new(
        name: &str,
        device_type: DeviceType,
        path: impl Into<String>,
        model: impl Into<String>,
        device: Box<dyn HWIDevice>,
        is_emulated: bool,
    ) -> Self {
        Self {
            name: name.into(),
            device_type,
            path: path.into(),
            model: model.into(),
            device,
            is_emulated,
            fingerprint: None,
            info: None,
        }
    }

    /// Returns the discovery display name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the device family.
    pub fn device_type(&self) -> DeviceType {
        self.device_type
    }

    /// Returns the source-specific discovery path.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns the discovery model identifier.
    pub fn model(&self) -> &str {
        &self.model
    }

    /// Returns the underlying wallet interface without invalidating query caches.
    pub fn device(&mut self) -> &mut Box<dyn HWIDevice> {
        &mut self.device
    }

    /// Returns whether discovery identified this device as an emulator.
    pub fn is_emulated(&self) -> bool {
        self.is_emulated
    }

    /// Creates a wallet on the device and clears the cached fingerprint and information.
    pub async fn setup_device(
        &mut self,
        options: SetupOptions,
        context: Option<DeviceContext>,
    ) -> Result<bool, HWIDeviceError> {
        let result = self.device.setup_device(options, context).await;
        self.clear_state();
        result
    }

    /// Restores a wallet on the device and clears the cached fingerprint and information.
    pub async fn restore_device(
        &mut self,
        options: RestoreOptions,
        context: Option<DeviceContext>,
    ) -> Result<bool, HWIDeviceError> {
        let result = self.device.restore_device(options, context).await;
        self.clear_state();
        result
    }

    /// Wipes the device and clears the cached fingerprint and information.
    pub async fn wipe_device(&mut self) -> Result<bool, HWIDeviceError> {
        let result = self.device.wipe_device().await;
        self.clear_state();
        result
    }

    /// Turns passphrase protection on or off and clears the cached fingerprint and information.
    pub async fn toggle_passphrase(&mut self) -> Result<bool, HWIDeviceError> {
        let result = self.device.toggle_passphrase().await;
        self.clear_state();
        result
    }

    /// A lifecycle command can change the seed or the device settings, even
    /// when it fails, so what was read before it no longer holds.
    fn clear_state(&mut self) {
        self.fingerprint = None;
        self.info = None;
    }

    /// Returns the last successfully queried fingerprint, without performing I/O.
    pub fn cached_fingerprint(&self) -> Option<Fingerprint> {
        self.fingerprint
    }

    /// Returns cached information, without performing I/O.
    pub fn cached_info(&self) -> Option<&Info> {
        self.info.as_ref()
    }

    /// Returns the cached fingerprint or queries the wallet and caches success.
    pub async fn fingerprint(&mut self) -> Result<Fingerprint, HWIDeviceError> {
        if let Some(fingerprint) = self.fingerprint {
            Ok(fingerprint)
        } else {
            let fingerprint = self.device.get_master_fingerprint().await?;
            self.fingerprint = Some(fingerprint);
            Ok(fingerprint)
        }
    }

    /// Returns a mismatch when nonempty reported networks exclude `expected`.
    ///
    /// This may query information; an empty network list is treated as unknown.
    pub async fn network_mismatch(
        &mut self,
        expected: Network,
    ) -> Result<Option<NetworkMismatch>, HWIDeviceError> {
        let info = self.info().await?;
        if info.networks.is_empty() || info.networks.contains(&expected) {
            return Ok(None);
        }
        Ok(Some(NetworkMismatch {
            expected,
            reported: info.networks,
        }))
    }

    /// Returns cached information or queries the device and caches success.
    ///
    /// Specter-DIY instead receives synthetic default information with version
    /// `"unavailable"`, because it has no version command.
    pub async fn info(&mut self) -> Result<Info, HWIDeviceError> {
        if let Some(ref info) = self.info {
            Ok(info.clone())
        } else if self.device_type == DeviceType::Specter {
            // Specter-DIY has no version command, so asking would fail the call.
            let info = Info {
                version: "unavailable".into(),
                ..Info::default()
            };
            self.info = Some(info.clone());
            Ok(info)
        } else {
            let info = self.device.get_info().await?;
            self.info = Some(info.clone());
            Ok(info)
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use bhwi::bitcoin::{
        bip32::{DerivationPath, Xpub},
        psbt::Psbt,
        secp256k1::ecdsa::Signature,
    };
    use futures::executor::block_on;

    use super::*;
    use crate::{
        DeviceBackup, DeviceContext, DisplayAddress, RestoreOptions, SetupOptions,
        WalletRegistration,
    };

    /// Answers only what `select` asks: unlock, the master fingerprint and, when
    /// `pin_locked` is set, the PIN state. Hands every PSBT back unsigned.
    pub(crate) struct Wallet {
        pub(crate) fingerprint: Fingerprint,
        pub(crate) refuses_unlock: bool,
        pub(crate) pin_locked: Option<Rc<std::cell::Cell<bool>>>,
    }

    #[async_trait(?Send)]
    impl HWIDevice for Wallet {
        async fn backup_device(&mut self) -> Result<DeviceBackup, HWIDeviceError> {
            unimplemented!()
        }
        async fn setup_device(
            &mut self,
            _: SetupOptions,
            _: Option<DeviceContext>,
        ) -> Result<bool, HWIDeviceError> {
            unimplemented!()
        }
        async fn wipe_device(&mut self) -> Result<bool, HWIDeviceError> {
            unimplemented!()
        }
        async fn restore_device(
            &mut self,
            _: RestoreOptions,
            _: Option<DeviceContext>,
        ) -> Result<bool, HWIDeviceError> {
            unimplemented!()
        }
        async fn toggle_passphrase(&mut self) -> Result<bool, HWIDeviceError> {
            unimplemented!()
        }
        async fn prompt_pin(&mut self) -> Result<bool, HWIDeviceError> {
            Ok(self.pin_locked.as_ref().is_some_and(|locked| locked.get()))
        }
        async fn send_pin(&mut self, _: Option<DeviceContext>) -> Result<bool, HWIDeviceError> {
            if let Some(locked) = &self.pin_locked {
                locked.set(false);
            }
            Ok(true)
        }
        async fn unlock(&mut self, _: Network) -> Result<(), HWIDeviceError> {
            if self.refuses_unlock {
                let refusal: Box<dyn std::error::Error + Send + Sync> =
                    "authentication refused".into();
                return Err(refusal.into());
            }
            Ok(())
        }
        async fn get_info(&mut self) -> Result<Info, HWIDeviceError> {
            Ok(Info {
                needs_pin_sent: self.pin_locked.as_ref().map(|locked| locked.get()),
                ..Info::default()
            })
        }
        async fn get_master_fingerprint(&mut self) -> Result<Fingerprint, HWIDeviceError> {
            if self.pin_locked.as_ref().is_some_and(|locked| locked.get()) {
                return Err(HWIDeviceError::new(common::Error::new(
                    ErrorKind::Locked,
                    "the wallet needs its PIN",
                )));
            }
            Ok(self.fingerprint)
        }
        async fn get_extended_pubkey(
            &mut self,
            _: DerivationPath,
            _: bool,
        ) -> Result<Xpub, HWIDeviceError> {
            unimplemented!()
        }
        async fn sign_message(
            &mut self,
            _: &[u8],
            _: DerivationPath,
        ) -> Result<(u8, Signature), HWIDeviceError> {
            unimplemented!()
        }
        async fn display_address(
            &mut self,
            _: DisplayAddress,
            _: Option<DeviceContext>,
        ) -> Result<String, HWIDeviceError> {
            unimplemented!()
        }
        async fn register_wallet(
            &mut self,
            _: &str,
            _: &str,
        ) -> Result<WalletRegistration, HWIDeviceError> {
            unimplemented!()
        }
        async fn sign_tx(
            &mut self,
            psbt: Psbt,
            _: Option<DeviceContext>,
        ) -> Result<Psbt, HWIDeviceError> {
            Ok(psbt)
        }
    }

    const REFUSING: [u8; 4] = [0xaa; 4];
    const UNLOCKED: [u8; 4] = [0xbb; 4];

    #[derive(Debug, thiserror::Error)]
    #[error("device went away")]
    struct Unplugged;

    impl ErrorKindOf for Unplugged {
        fn error_kind(&self) -> ErrorKind {
            ErrorKind::Disconnected
        }
    }

    /// A wallet that refuses authentication, then one that unlocks.
    struct Wallets(DeviceType);

    #[async_trait(?Send)]
    impl DeviceSource for Wallets {
        type Error = Unplugged;

        async fn list(&self, _: &DeviceSelector) -> Result<Vec<DeviceCandidate>, Self::Error> {
            Ok(["refusing", "unlocked"]
                .into_iter()
                .map(|path| DeviceCandidate {
                    device_type: self.0,
                    name: "wallet".to_owned(),
                    model: "wallet".to_owned(),
                    path: path.to_owned(),
                    is_emulated: true,
                })
                .collect())
        }

        async fn open(
            &self,
            candidate: &DeviceCandidate,
            _: &DeviceSelector,
            _: Option<&PairingCodePrompt>,
            _: Option<&HostInteractionFactory>,
        ) -> Result<Device, Self::Error> {
            let refuses_unlock = candidate.path == "refusing";
            let wallet = Wallet {
                fingerprint: Fingerprint::from(if refuses_unlock { REFUSING } else { UNLOCKED }),
                refuses_unlock,
                pin_locked: None,
            };
            Ok(Device::new(
                &candidate.name,
                candidate.device_type,
                &candidate.path,
                &candidate.model,
                Box::new(wallet),
                candidate.is_emulated,
            ))
        }
    }

    fn manager(fingerprint: Option<Fingerprint>) -> DeviceManager<Wallets> {
        let selector = DeviceSelector {
            fingerprint,
            ..DeviceSelector::default()
        };
        DeviceManager::new(Wallets(DeviceType::Trezor), selector)
    }

    #[cfg(all(feature = "bitbox", any(feature = "trezor", feature = "keepkey")))]
    #[test]
    fn a_bitbox02_refuses_any_supplied_passphrase() {
        for passphrase in [Some("secret"), Some(""), None] {
            let selector = DeviceSelector {
                fingerprint: Some(Fingerprint::from(UNLOCKED)),
                passphrase: passphrase.map(|p| HostPassphrase::new(p.to_owned())),
                ..DeviceSelector::default()
            };
            let result =
                block_on(DeviceManager::new(Wallets(DeviceType::BitBox02), selector).select());
            assert_eq!(
                matches!(result, Err(SelectError::HostPassphraseRejected)),
                passphrase.is_some()
            );
        }
    }

    #[test]
    fn a_refused_unlock_ends_selection_when_no_fingerprint_was_named() {
        let err = block_on(manager(None).select())
            .err()
            .expect("the refusal is reported");
        assert!(matches!(err, SelectError::Device(_)));
    }

    #[test]
    fn a_refused_unlock_is_skipped_while_looking_for_a_named_fingerprint() {
        let unlocked = Fingerprint::from(UNLOCKED);
        let (device, skipped) =
            block_on(manager(Some(unlocked)).select()).expect("the named wallet is found");
        assert_eq!(
            device.expect("a wallet").cached_fingerprint(),
            Some(unlocked)
        );
        assert_eq!(skipped.len(), 1);
    }

    /// One Trezor that still needs its PIN.
    #[cfg(feature = "trezor")]
    struct LockedTrezor(Rc<std::cell::Cell<bool>>);

    #[cfg(feature = "trezor")]
    #[async_trait(?Send)]
    impl DeviceSource for LockedTrezor {
        type Error = Unplugged;

        async fn list(&self, _: &DeviceSelector) -> Result<Vec<DeviceCandidate>, Self::Error> {
            Ok(vec![DeviceCandidate {
                device_type: DeviceType::Trezor,
                name: "trezor".to_owned(),
                model: "trezor_one".to_owned(),
                path: "locked".to_owned(),
                is_emulated: true,
            }])
        }

        async fn open(
            &self,
            candidate: &DeviceCandidate,
            _: &DeviceSelector,
            _: Option<&PairingCodePrompt>,
            _: Option<&HostInteractionFactory>,
        ) -> Result<Device, Self::Error> {
            let wallet = Wallet {
                fingerprint: Fingerprint::from(UNLOCKED),
                refuses_unlock: false,
                pin_locked: Some(self.0.clone()),
            };
            Ok(Device::new(
                &candidate.name,
                candidate.device_type,
                &candidate.path,
                &candidate.model,
                Box::new(wallet),
                candidate.is_emulated,
            ))
        }
    }

    #[cfg(feature = "trezor")]
    struct Keypad;

    #[cfg(feature = "trezor")]
    #[async_trait(?Send)]
    impl PinPrompt for Keypad {
        async fn request_pin(&self) -> Result<String, HWIDeviceError> {
            Ok("1".to_owned())
        }
    }

    /// Trezors that each still need their PIN, on paths `0`, `1`, ...
    #[cfg(feature = "trezor")]
    struct LockedTrezors(Vec<(Fingerprint, Rc<std::cell::Cell<bool>>)>);

    #[cfg(feature = "trezor")]
    #[async_trait(?Send)]
    impl DeviceSource for LockedTrezors {
        type Error = Unplugged;

        async fn list(&self, _: &DeviceSelector) -> Result<Vec<DeviceCandidate>, Self::Error> {
            Ok((0..self.0.len())
                .map(|index| DeviceCandidate {
                    device_type: DeviceType::Trezor,
                    name: "trezor".to_owned(),
                    model: "trezor_one".to_owned(),
                    path: index.to_string(),
                    is_emulated: true,
                })
                .collect())
        }

        async fn open(
            &self,
            candidate: &DeviceCandidate,
            _: &DeviceSelector,
            _: Option<&PairingCodePrompt>,
            _: Option<&HostInteractionFactory>,
        ) -> Result<Device, Self::Error> {
            let (fingerprint, locked) = &self.0[candidate.path.parse::<usize>().unwrap()];
            let wallet = Wallet {
                fingerprint: *fingerprint,
                refuses_unlock: false,
                pin_locked: Some(locked.clone()),
            };
            Ok(Device::new(
                &candidate.name,
                candidate.device_type,
                &candidate.path,
                &candidate.model,
                Box::new(wallet),
                candidate.is_emulated,
            ))
        }
    }

    #[cfg(feature = "trezor")]
    #[test]
    fn every_locked_wallet_is_unlocked_until_the_fingerprint_matches() {
        let wanted = Fingerprint::from(UNLOCKED);
        let first = Rc::new(std::cell::Cell::new(true));
        let second = Rc::new(std::cell::Cell::new(true));
        let source = LockedTrezors(vec![
            (Fingerprint::from(REFUSING), first.clone()),
            (wanted, second.clone()),
        ]);
        let selector = DeviceSelector {
            fingerprint: Some(wanted),
            ..DeviceSelector::default()
        };
        let manager = DeviceManager::new(source, selector).with_pin_prompt(Rc::new(Keypad));

        let (device, skipped) = block_on(manager.select()).expect("selection runs");

        assert_eq!(
            device.expect("the second wallet").cached_fingerprint(),
            Some(wanted)
        );
        assert!(!first.get() && !second.get());
        assert!(skipped.is_empty());
    }

    #[cfg(feature = "trezor")]
    #[test]
    fn a_pin_prompt_unlocks_a_trezor_chosen_without_a_fingerprint() {
        for prompted in [true, false] {
            let locked = Rc::new(std::cell::Cell::new(true));
            let mut manager =
                DeviceManager::new(LockedTrezor(locked.clone()), DeviceSelector::default());
            if prompted {
                manager = manager.with_pin_prompt(Rc::new(Keypad));
            }
            let (device, _) = block_on(manager.select()).expect("the Trezor is chosen");
            assert!(device.is_some());
            assert_eq!(locked.get(), !prompted);
        }
    }

    #[test]
    fn taproot_support_matches_python_hwi() {
        assert!(can_sign_taproot(
            DeviceType::Ledger,
            "ledger_nano_s_simulator"
        ));
        assert!(!can_sign_taproot(
            DeviceType::BitBox02,
            "bitbox02_simulator"
        ));
        assert!(!can_sign_taproot(DeviceType::Jade, "jade_simulator"));
        assert!(can_sign_taproot(
            DeviceType::Coldcard,
            "coldcard_simulator_edge"
        ));
        assert!(!can_sign_taproot(
            DeviceType::Coldcard,
            "coldcard_simulator"
        ));
        assert!(can_sign_taproot(DeviceType::Trezor, "trezor_t"));
        assert!(!can_sign_taproot(DeviceType::Trezor, "trezor_one"));
    }

    #[test]
    fn an_interpreter_error_reads_as_its_cause() {
        let wrapped: crate::Error<std::io::Error, std::io::Error> = crate::Error::Interpreter(
            bhwi::common::Error::new(ErrorKind::InvalidInput, "Passphrase too long"),
        );
        assert_eq!(wrapped.to_string(), "[InvalidInput] Passphrase too long");
        assert_eq!(
            std::error::Error::source(&wrapped)
                .expect("the cause is kept")
                .to_string(),
            "[InvalidInput] Passphrase too long"
        );

        let skipped = SkippedDevice::new(DeviceType::KeepKey, "keepkey", "udp:11044", &wrapped);
        assert_eq!(
            skipped.error,
            bhwi::common::Error::new(ErrorKind::InvalidInput, "Passphrase too long")
        );
        assert_eq!(
            skipped.error.to_string(),
            "[InvalidInput] Passphrase too long"
        );
    }

    #[test]
    fn a_transport_error_keeps_the_layer_that_carries_its_meaning() {
        let wrapped = HWIDeviceError::with_kind(
            crate::Error::<std::io::Error, std::io::Error>::Transport {
                kind: ErrorKind::Transport,
                error: std::io::Error::other("Broken pipe"),
            },
            ErrorKind::Transport,
        );

        let skipped = SkippedDevice::new(DeviceType::KeepKey, "keepkey", "udp:11044", &wrapped);
        assert_eq!(skipped.error.kind(), ErrorKind::Transport);
        assert_eq!(
            skipped.error.to_string(),
            "[Transport] transport error: Broken pipe"
        );
    }

    #[cfg(feature = "trezor")]
    struct Replies(std::collections::VecDeque<Result<Vec<u8>, std::io::Error>>);

    #[cfg(feature = "trezor")]
    impl Replies {
        fn new(replies: impl IntoIterator<Item = Result<Vec<u8>, std::io::Error>>) -> Self {
            Self(replies.into_iter().collect())
        }
    }

    #[cfg(feature = "trezor")]
    #[async_trait(?Send)]
    impl crate::Transport for Replies {
        type Error = std::io::Error;

        async fn exchange(&mut self, _: &[u8], _: bool) -> Result<Vec<u8>, Self::Error> {
            self.0.pop_front().expect("a scripted reply")
        }

        fn error_kind(&self, error: &Self::Error) -> ErrorKind {
            crate::transport::io_error_kind(error)
        }
    }

    #[cfg(feature = "trezor")]
    fn raised<F>(error: &HWIDeviceError) -> common::Error
    where
        F: std::error::Error + 'static,
    {
        match std::error::Error::source(error)
            .and_then(|source| source.downcast_ref::<crate::Error<std::io::Error, F>>())
        {
            Some(crate::Error::Interpreter(error)) => error.clone(),
            other => panic!("expected an interpreter error, got {other:?}"),
        }
    }

    #[cfg(feature = "trezor")]
    fn assert_kept_whole(error: &HWIDeviceError, raised: &common::Error) {
        assert_eq!(classify_error(error), *raised);
        let skipped = SkippedDevice::new(DeviceType::Trezor, "trezor_one", "udp:21324", error);
        assert_eq!(skipped.error, *raised);
        assert_eq!(skipped.error.to_string(), error.to_string());
    }

    #[cfg(feature = "trezor")]
    fn trezor_reply(
        message_type: bhwi::trezor::api::MessageType,
        payload: &[u8],
    ) -> Result<Vec<u8>, std::io::Error> {
        Ok(bhwi::trezor::api::frame(message_type as u16, payload))
    }

    #[cfg(feature = "trezor")]
    #[test]
    fn a_trezor_failure_keeps_its_kind_code_and_message() {
        use bhwi::trezor::{TrezorError, api::MessageType};

        // `Failure`: field 1 is the code (7, PIN invalid), field 2 the message.
        let mut failure = vec![0x08, 0x07, 0x12, 0x0b];
        failure.extend_from_slice(b"PIN invalid");
        let mut trezor =
            crate::Trezor::new(Replies::new([trezor_reply(MessageType::Failure, &failure)]));

        let error = block_on(HWIDevice::get_master_fingerprint(&mut trezor))
            .expect_err("the device reports a failure");

        let raised = raised::<TrezorError>(&error);
        assert_eq!(raised.kind(), ErrorKind::WrongPin);
        assert_eq!(raised.device_code(), Some(common::DeviceCode::Trezor(7)));
        assert_eq!(raised.message(), "PIN invalid");
        assert_kept_whole(&error, &raised);

        #[derive(Debug, thiserror::Error)]
        #[error("getting fingerprint failed")]
        struct Context(#[source] crate::HWIDeviceError);
        let classified = classify_error(&Context(error));
        assert_eq!(classified.kind(), ErrorKind::WrongPin);
        assert_eq!(
            classified.message(),
            "getting fingerprint failed: PIN invalid"
        );

        #[derive(Debug, thiserror::Error)]
        #[error("getting fingerprint failed: {0}")]
        struct Quoting(#[source] common::Error);
        let quoted = classify_error(&Quoting(common::Error::new(
            ErrorKind::WrongPin,
            "PIN invalid",
        )));
        assert_eq!(
            quoted.to_string(),
            "[WrongPin] getting fingerprint failed: PIN invalid"
        );
    }

    #[cfg(feature = "trezor")]
    #[test]
    fn a_disconnect_keeps_the_kind_recorded_by_the_device_error() {
        let mut trezor = crate::Trezor::new(Replies::new([Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "device went away",
        ))]));

        let error = block_on(HWIDevice::get_master_fingerprint(&mut trezor))
            .expect_err("the transport fails");

        let classified = classify_error(&error);
        assert_eq!(classified.kind(), ErrorKind::Disconnected);
        assert_eq!(classified.device_code(), None);
        assert_eq!(classified.data(), None);
        assert_eq!(
            classified.to_string(),
            "[Disconnected] transport error: device went away"
        );
        let skipped = SkippedDevice::new(DeviceType::Trezor, "trezor_one", "udp:21324", &error);
        assert_eq!(skipped.error, classified);
        assert!(!is_user_cancelled(&error));
    }

    #[cfg(feature = "trezor")]
    struct CancellingTrezor;

    #[cfg(feature = "trezor")]
    #[async_trait(?Send)]
    impl DeviceSource for CancellingTrezor {
        type Error = Unplugged;

        async fn list(&self, _: &DeviceSelector) -> Result<Vec<DeviceCandidate>, Self::Error> {
            Ok(vec![DeviceCandidate {
                device_type: DeviceType::Trezor,
                name: "trezor".to_owned(),
                model: "trezor_one".to_owned(),
                path: "udp:21324".to_owned(),
                is_emulated: true,
            }])
        }

        async fn open(
            &self,
            candidate: &DeviceCandidate,
            _: &DeviceSelector,
            _: Option<&PairingCodePrompt>,
            _: Option<&HostInteractionFactory>,
        ) -> Result<Device, Self::Error> {
            use bhwi::trezor::api::MessageType;
            // `Failure`: field 1 is the code (4, action cancelled), field 2 the message.
            let mut failure = vec![0x08, 0x04, 0x12, 0x18];
            failure.extend_from_slice(b"Action cancelled by user");
            let replies = Replies::new([
                trezor_reply(MessageType::Features, &[]),
                trezor_reply(MessageType::Failure, &failure),
            ]);
            Ok(Device::new(
                &candidate.name,
                candidate.device_type,
                &candidate.path,
                &candidate.model,
                Box::new(crate::Trezor::new(replies)),
                candidate.is_emulated,
            ))
        }
    }

    #[cfg(feature = "trezor")]
    #[test]
    fn a_cancel_on_the_device_ends_selection_instead_of_skipping_it() {
        let selector = DeviceSelector {
            fingerprint: Some(Fingerprint::from(UNLOCKED)),
            ..DeviceSelector::default()
        };
        let err = block_on(DeviceManager::new(CancellingTrezor, selector).select())
            .err()
            .expect("the cancel is reported");

        let SelectError::Device(err) = err else {
            panic!("expected the device error, got {err:?}");
        };
        assert_eq!(err.kind(), Some(ErrorKind::UserCancelled));
        let raised = raised::<bhwi::trezor::TrezorError>(&err);
        assert_eq!(raised.device_code(), Some(common::DeviceCode::Trezor(4)));

        let built = crate::HWIDeviceError::new(common::Error::new(
            ErrorKind::UserCancelled,
            "action canceled by the user",
        ));
        assert_eq!(built.kind(), Some(ErrorKind::UserCancelled));
        let boxed: Box<dyn std::error::Error + Send + Sync> = Box::new(common::Error::new(
            ErrorKind::UserCancelled,
            "action canceled by the user",
        ));
        let converted = crate::HWIDeviceError::from(boxed);
        assert_eq!(converted.kind(), Some(ErrorKind::UserCancelled));
    }

    #[test]
    fn only_seed_from_host_devices_are_manageable() {
        for device_type in DeviceType::ALL {
            assert_eq!(
                supports_device_management(device_type),
                matches!(
                    device_type,
                    DeviceType::BitBox02 | DeviceType::KeepKey | DeviceType::Trezor
                ),
                "{device_type}"
            );
        }
    }

    #[test]
    fn multisig_display_address_needs_a_descriptor_capable_device() {
        for device_type in DeviceType::ALL {
            assert_eq!(
                supports_multisig_display_address(device_type),
                matches!(
                    device_type,
                    DeviceType::Coldcard
                        | DeviceType::Jade
                        | DeviceType::KeepKey
                        | DeviceType::Trezor
                ),
                "{device_type}"
            );
        }
    }
}
