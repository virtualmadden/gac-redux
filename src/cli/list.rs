//! `gac list`: the accounts and roles from the inventory.

use std::fmt::Write as _;

use serde::Serialize;

use crate::auth::botocore_json::timestamp;
use crate::cli::ListArgs;
use crate::cli::context::Context;
use crate::error::Result;
use crate::portal::Account;
use crate::ui;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Listing<'a> {
    session: &'a str,
    fetched_at: String,
    accounts: &'a [Account],
}

pub async fn run(ctx: &Context, args: ListArgs) -> Result<()> {
    let files = ctx.files().await?;
    let session = ctx.resolve_session(&files, None)?;
    let snapshot = ctx.accounts(&session, args.refresh).await?;
    let text = if args.json {
        let listing = Listing {
            session: session.cache_key(),
            fetched_at: timestamp::format(snapshot.fetched_at),
            accounts: &snapshot.items,
        };
        ui::json(&listing)
    } else {
        table(&snapshot.items)
    };
    ui::output(text)
}

fn table(accounts: &[Account]) -> String {
    let rows: Vec<[String; 3]> = accounts
        .iter()
        .flat_map(|a| {
            let name = ui::sanitize_terminal(&a.name);
            a.roles
                .iter()
                .map(move |r| [a.id.to_string(), name.clone(), r.to_string()])
        })
        .collect();
    let header = ["ACCOUNT ID", "ACCOUNT NAME", "ROLE"];
    let width = |col: usize| {
        rows.iter()
            .map(|row| row[col].chars().count())
            .chain([header[col].len()])
            .max()
            .unwrap_or_default()
    };
    let (w0, w1) = (width(0), width(1));
    let mut out = String::new();
    let _ = writeln!(out, "{:<w0$}  {:<w1$}  {}", header[0], header[1], header[2]);
    for row in &rows {
        let _ = writeln!(out, "{:<w0$}  {:<w1$}  {}", row[0], row[1], row[2]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aligns_columns() {
        let accounts = [Account {
            id: "111122223333".parse().unwrap(),
            name: "payments-prod".into(),
            email: None,
            roles: vec![
                "AdministratorAccess".parse().unwrap(),
                "ReadOnly".parse().unwrap(),
            ],
        }];
        insta::assert_snapshot!(table(&accounts), @r"
        ACCOUNT ID    ACCOUNT NAME   ROLE
        111122223333  payments-prod  AdministratorAccess
        111122223333  payments-prod  ReadOnly
        ");
    }
}
