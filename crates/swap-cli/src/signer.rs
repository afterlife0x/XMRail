//! `xmr-sol-swap signer`: holds the Solana key in a process of its own, which
//! signs only what the swap driver needs (CLI-16, docs/MAKER.md). Run it as
//! another Unix user, so that the client cannot read the key.

use std::{path::Path, time::Duration};

use anyhow::{anyhow, bail, ensure, Context, Result};
use solana_keypair::Keypair;
use swap_solana::signer::{Policy, TxSigner, MAX_LINE};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
};
use tracing::{info, warn};

/// Opens the socket. Whoever connects must run as `client`; the mode only
/// keeps others from trying when that is our own user.
pub fn listen(path: &Path, client: u32) -> Result<UnixListener> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => {
            // Another signer may be serving it: two would count two budgets.
            ensure!(
                std::os::unix::net::UnixStream::connect(path).is_err(),
                "another signer is serving {}",
                path.display()
            );
            std::fs::remove_file(path)?;
        }
        Ok(_) => bail!("{} exists and is not a socket", path.display()),
        Err(_) => {}
    }
    let listener = UnixListener::bind(path).with_context(|| format!("opening {}", path.display()))?;
    let own = std::fs::metadata(path)?.uid();
    let mode = if client == own { 0o600 } else { 0o666 };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(listener)
}

/// Serves signatures for ever, one request at a time.
pub async fn serve(listener: UnixListener, client: u32, key: Keypair, mut policy: Policy) -> Result<()> {
    // Time that no change of the system clock moves: it decides when an hour's
    // budget is free again.
    let start = tokio::time::Instant::now();
    loop {
        let stream = match listener.accept().await {
            Ok((s, _)) => s,
            Err(e) => {
                warn!("signer socket: {e}");
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        match stream.peer_cred() {
            Ok(c) if c.uid() == client => {}
            Ok(c) => {
                warn!(uid = c.uid(), "refusing a connection from another user");
                continue;
            }
            Err(e) => {
                warn!("cannot tell who connects: {e}");
                continue;
            }
        }
        // Short, so that a client that stalls does not keep the others waiting.
        let served = tokio::time::timeout(Duration::from_secs(2), answer(stream, &key, &mut policy, start.elapsed()));
        match served.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => warn!("signer connection: {e:#}"),
            Err(_) => warn!("signer connection: the client stalled"),
        }
    }
}

async fn answer(stream: UnixStream, key: &Keypair, policy: &mut Policy, now: Duration) -> Result<()> {
    let (read, mut write) = stream.into_split();
    let mut line = String::new();
    BufReader::new(read.take(MAX_LINE)).read_line(&mut line).await?;
    let result = match line.trim_end().split_once(' ') {
        None if line.trim_end() == "pubkey" => Ok(TxSigner::pubkey(key).to_string()),
        Some(("sign", message)) => sign(message, key, policy, now).await,
        _ => Err(anyhow!("unknown request")),
    };
    let reply = match result {
        Ok(v) => format!("ok {v}\n"),
        Err(e) => {
            warn!("refused: {e:#}");
            format!("refused {e:#}\n")
        }
    };
    write.write_all(reply.as_bytes()).await?;
    Ok(())
}

async fn sign(message: &str, key: &Keypair, policy: &mut Policy, now: Duration) -> Result<String> {
    let bytes = bs58::decode(message).into_vec().map_err(|_| anyhow!("the message is not base58"))?;
    let what = policy.allow(&bytes, now)?;
    let signature = TxSigner::sign(key, &bytes).await?;
    info!(%signature, "signed a {what}");
    Ok(signature.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use swap_solana::{
        program::{system_transfer, Escrow},
        signer::{RemoteSigner, Rules},
        Pubkey,
    };

    #[tokio::test]
    async fn a_client_gets_the_signatures_the_rules_allow() {
        use std::os::unix::fs::MetadataExt;
        let dir = std::env::temp_dir().join(format!("xss-sig-{:x}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let uid = std::fs::metadata(&dir).unwrap().uid();
        let path = dir.join("s");
        let key = Keypair::new();
        let own = TxSigner::pubkey(&key);
        let program_id = Pubkey::new_unique();
        let rules = Rules {
            own,
            program_id,
            mint: None,
            max_lock: 1,
            max_locked_per_hour: 1,
            max_gas_top_up: 0,
            max_costs_per_hour: 1_000_000,
            cold: None,
        };
        assert!(RemoteSigner::connect(&path).await.is_err());
        let server = |client| {
            let key = key.insecure_clone();
            let listener = listen(&path, client).unwrap();
            tokio::spawn(serve(listener, client, key, Policy::new(rules.clone())))
        };
        let task = server(uid);
        let remote = RemoteSigner::connect(&path).await.unwrap();
        assert_eq!(remote.pubkey(), own);
        let message = |ix| solana_transaction::Transaction::new_with_payer(&[ix], Some(&own)).message.serialize();
        let claim = message(Escrow::new(program_id).claim(&Pubkey::new_unique(), &[3; 32]));
        let signature = remote.sign(&claim).await.unwrap();
        assert!(signature.verify(own.as_ref(), &claim));
        let theft = message(system_transfer(&own, &Pubkey::new_unique(), 1));
        assert!(remote.sign(&theft).await.unwrap_err().to_string().contains("may not be sent"));
        assert!(listen(&path, uid).unwrap_err().to_string().contains("another signer"));
        // Another user gets no answer at all.
        task.abort();
        let _ = task.await;
        server(uid + 1);
        assert!(remote.sign(&claim).await.is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
