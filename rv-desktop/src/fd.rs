use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd, RawFd};

pub struct FdGuard(Option<OwnedFd>);

impl FdGuard {
    pub fn new(fd: RawFd) -> Self {
        Self(Some(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    pub fn release(mut self) {
        if let Some(fd) = self.0.take() {
            let _ = fd.into_raw_fd();
        }
    }
}
