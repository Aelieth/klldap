use crate::components::{
    table_columns::{ColAction, ColSpec, TableColumns},
    table_pager::{PageAction, Pager},
    table_sort::{Sort, compare_cells, compare_text},
};
use crate::infra::common_component::{CommonComponent, CommonComponentParts};
use anyhow::Result;
use chrono::{DateTime, Utc};
use graphql_client::GraphQLQuery;
use std::cmp::Ordering;
use yew::prelude::*;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/get_nfs_hosts.graphql",
    response_derives = "Debug, Clone",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct GetNfsHosts;

use get_nfs_hosts::ResponseData;
pub type Host = get_nfs_hosts::GetNfsHostsNfsHosts;

const EMPTY: &str = "No hosts yet.";
const EMPTY_HOVER: &str = "A host appears here when it checks in.";
const GET_HOST: &str = "Get NFS-KLLDAP-host";
const HOST_RELEASES: &str = "https://github.com/Aelieth/nfs-klldap-host/releases/latest";
const RELEASE_HOVER: &str = "Opens the latest release on GitHub.";
const HOST_COLS: [ColSpec; 5] = [
    ColSpec::flex("host", 270, 120),
    ColSpec::resizable("account", 220, 100),
    ColSpec::resizable("address", 220, 110),
    ColSpec::resizable("seen", 176, 120),
    ColSpec::resizable("revision", 150, 100),
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Column {
    Host,
    Account,
    Address,
    Seen,
    Revision,
}

pub struct NfsHosts {
    common: CommonComponentParts<Self>,
    hosts: Option<Vec<Host>>,
    sort: Sort<Column>,
    pager: Pager,
    columns: TableColumns,
}

pub enum Msg {
    Hosts(Result<ResponseData>),
    Sort(Column),
    Page(PageAction),
    Columns(ColAction),
}

impl CommonComponent<NfsHosts> for NfsHosts {
    fn handle_msg(&mut self, _ctx: &Context<Self>, msg: Msg) -> Result<bool> {
        match msg {
            Msg::Hosts(response) => {
                self.hosts = Some(response?.nfs_hosts);
                Ok(true)
            }
            Msg::Sort(column) => {
                self.sort = self.sort.clicked(column);
                self.pager.reset();
                Ok(true)
            }
            Msg::Page(action) => {
                let total = self.hosts.as_ref().map_or(0, Vec::len);
                self.pager.apply(action, total);
                Ok(true)
            }
            Msg::Columns(action) => Ok(self.columns.apply(action)),
        }
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

impl Component for NfsHosts {
    type Message = Msg;
    type Properties = ();

    fn create(ctx: &Context<Self>) -> Self {
        let mut table = NfsHosts {
            common: CommonComponentParts::<Self>::create(),
            hosts: None,
            sort: Sort::ascending(Column::Host),
            pager: Pager::default(),
            columns: TableColumns::load("nfs-hosts"),
        };
        table.common.call_graphql::<GetNfsHosts, _>(
            ctx,
            get_nfs_hosts::Variables {},
            Msg::Hosts,
            "Error trying to fetch the hosts",
        );
        table
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Self::Message) -> bool {
        CommonComponentParts::<Self>::update(self, ctx, msg)
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        html! {
            <>
                {self.table(ctx)}
                {self.view_errors()}
            </>
        }
    }
}

impl NfsHosts {
    fn view_errors(&self) -> Html {
        match &self.common.error {
            None => html! {},
            Some(error) => html! {
                <div class="alert alert-danger mt-3">{"Error: "}{error.to_string()}</div>
            },
        }
    }

    fn shown(&self) -> Vec<&Host> {
        let mut hosts: Vec<&Host> = self.hosts.iter().flatten().collect();
        let sort = self.sort;
        hosts.sort_by(|a, b| host_order(a, b, sort));
        hosts
    }

    fn table(&self, ctx: &Context<Self>) -> Html {
        let on_sort = ctx.link().callback(Msg::Sort);
        let on_col = ctx.link().callback(Msg::Columns);
        let head = |spec, label, column| {
            self.columns.sort_header(
                spec,
                (label, None, column),
                self.sort,
                &on_sort,
                &on_col,
                "",
            )
        };
        let empty = match &self.hosts {
            None => Some("Loading..."),
            Some(hosts) if hosts.is_empty() => Some(EMPTY),
            Some(_) => None,
        };
        let shown = self.shown();
        let total = shown.len();
        let visible = self.pager.slice(&shown);
        let pager = match &self.hosts {
            Some(_) => self.pager.view(total, &ctx.link().callback(Msg::Page)),
            None => html! {},
        };
        html! {
            <>
                <div class="table-responsive">
                    <table
                        class="table table-hover tbl-cols"
                        style={self.columns.table_style(&HOST_COLS)}>
                        {self.columns.colgroup(&HOST_COLS)}
                        <thead>
                            <tr>
                                {head(HOST_COLS[0], "Host", Column::Host)}
                                {head(HOST_COLS[1], "Account", Column::Account)}
                                {head(HOST_COLS[2], "Address", Column::Address)}
                                {head(HOST_COLS[3], "Last seen", Column::Seen)}
                                {head(HOST_COLS[4], "Revision", Column::Revision)}
                            </tr>
                        </thead>
                        <tbody>
                            {match empty {
                                Some(EMPTY) => html! {
                                    <tr>
                                        <td colspan="5" class="text-muted" title={EMPTY_HOVER}>
                                            {EMPTY}{" "}
                                            <a
                                                class="ext-link"
                                                href={HOST_RELEASES}
                                                target="_blank"
                                                rel="noopener noreferrer"
                                                title={RELEASE_HOVER}
                                            >
                                                {GET_HOST}
                                            </a>
                                        </td>
                                    </tr>
                                },
                                Some(text) => html! {
                                    <tr><td colspan="5" class="text-muted">{text}</td></tr>
                                },
                                None => html! {},
                            }}
                            {for visible.iter().map(|host| host_rows(host))}
                        </tbody>
                    </table>
                </div>
                {pager}
            </>
        }
    }
}

fn host_rows(host: &Host) -> Html {
    let address = host.address.clone().unwrap_or_default();
    let seen_at = seen(&host.last_seen);
    html! {
        <>
            <tr>
                <td title={host.name.clone()}>{&host.name}</td>
                <td title={host.account.clone()}>{&host.account}</td>
                <td title={address.clone()}>{address}</td>
                <td title={seen_at.clone()}>{seen_at}</td>
                <td title={host.revision.clone()}>{&host.revision}</td>
            </tr>
            {for host.shares.iter().map(|share| html! {
                <tr class="text-muted">
                    <td class="ps-4" title={share.name.clone()}>{&share.name}</td>
                    <td colspan="3" class="tbl-col-clip" title={share.pseudo.clone()}>
                        <code>{&share.pseudo}</code>
                    </td>
                    <td>{acl_word(share.acl)}</td>
                </tr>
            })}
        </>
    }
}

fn host_order(a: &Host, b: &Host, sort: Sort<Column>) -> Ordering {
    let by_column = match sort.key {
        Column::Host => compare_cells(&a.name, &b.name, sort),
        Column::Account => compare_cells(&a.account, &b.account, sort),
        Column::Address => compare_cells(
            a.address.as_deref().unwrap_or(""),
            b.address.as_deref().unwrap_or(""),
            sort,
        ),
        Column::Seen => sort.directed(a.last_seen.cmp(&b.last_seen)),
        Column::Revision => sort.directed(revision_number(a).cmp(&revision_number(b))),
    };
    by_column
        .then_with(|| compare_text(&a.name, &b.name))
        .then_with(|| compare_text(&a.account, &b.account))
}

fn revision_number(host: &Host) -> u64 {
    host.revision.parse().unwrap_or(0)
}

fn seen(when: &DateTime<Utc>) -> String {
    when.naive_local().format("%Y-%m-%d %H:%M").to_string()
}

fn acl_word(acl: bool) -> &'static str {
    if acl { "ACL" } else { "no ACL" }
}

#[cfg(test)]
mod tests {
    use super::{Column, Host, Sort, acl_word, host_order, seen};
    use chrono::{DateTime, Utc};

    fn host(name: &str, account: &str, seen_at: &str, revision: &str) -> Host {
        Host {
            name: name.into(),
            account: account.into(),
            address: None,
            last_seen: DateTime::parse_from_rfc3339(seen_at)
                .unwrap()
                .with_timezone(&Utc),
            revision: revision.into(),
            shares: vec![],
        }
    }

    #[test]
    fn a_share_with_an_acl_says_so() {
        assert_eq!(acl_word(true), "ACL");
        assert_eq!(acl_word(false), "no ACL");
    }

    #[test]
    fn hosts_order_through_the_shared_sort() {
        let b = host("b", "a", "2026-06-01T15:00:40Z", "9");
        let a = host("a", "b", "2026-06-01T15:00:01Z", "10");
        assert!(host_order(&a, &b, Sort::ascending(Column::Host)).is_lt());
        assert!(host_order(&a, &b, Sort::descending(Column::Host)).is_gt());
        assert_eq!(seen(&a.last_seen), seen(&b.last_seen));
        assert!(host_order(&a, &b, Sort::ascending(Column::Seen)).is_lt());
        assert!(host_order(&b, &a, Sort::ascending(Column::Revision)).is_lt());
    }
}
