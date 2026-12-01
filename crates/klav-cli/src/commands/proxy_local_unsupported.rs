//! `klav proxy local`: the proxy on this machine runs only on Unix.

use crate::cli::ProxyLocalCommand;
use crate::context::Ctx;
use crate::error::{CliResult, usage};

pub(crate) async fn local_cmd(_ctx: &mut Ctx, _cmd: ProxyLocalCommand) -> CliResult<()> {
    Err(usage("`klav proxy local` is not available on Windows"))
}
