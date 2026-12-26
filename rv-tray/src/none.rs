use crate::{Icons, Shared};

pub struct Link;

impl Link {
    pub fn wake(&self) {}

    pub fn close(&self) {}
}

pub fn link() -> std::io::Result<(Link, ())> {
    Ok((Link, ()))
}

pub fn run(_: &Shared, _: Icons, _: ()) {}
