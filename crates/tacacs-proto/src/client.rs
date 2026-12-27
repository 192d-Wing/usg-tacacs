// SPDX-License-Identifier: Apache-2.0
//! Minimal client-side helpers to read validated TACACS+ responses.

use crate::{
    AccountingResponse, AuthenReply, AuthorizationResponse, Transport, read_accounting_response,
    read_authen_reply, read_author_response,
};
use anyhow::Result;

pub async fn recv_authorization<R>(
    reader: &mut R,
    transport: Transport<'_>,
) -> Result<Option<AuthorizationResponse>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    read_author_response(reader, transport).await
}

pub async fn recv_accounting<R>(
    reader: &mut R,
    transport: Transport<'_>,
) -> Result<Option<AccountingResponse>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    read_accounting_response(reader, transport).await
}

pub async fn recv_authentication<R>(
    reader: &mut R,
    transport: Transport<'_>,
) -> Result<Option<AuthenReply>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    read_authen_reply(reader, transport).await
}
