use crate::infra::common_component::{CommonComponent, CommonComponentParts};
use anyhow::Result;
use chrono::{DateTime, Utc};
use graphql_client::GraphQLQuery;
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

pub struct NfsHosts {
    common: CommonComponentParts<Self>,
    hosts: Option<Vec<Host>>,
}

pub enum Msg {
    Hosts(Result<ResponseData>),
}

impl CommonComponent<NfsHosts> for NfsHosts {
    fn handle_msg(&mut self, _ctx: &Context<Self>, msg: Msg) -> Result<bool> {
        match msg {
            Msg::Hosts(response) => {
                self.hosts = Some(response?.nfs_hosts);
                Ok(true)
            }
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

    fn view(&self, _ctx: &Context<Self>) -> Html {
        html! {
            <>
                {self.error_line()}
                {self.table()}
            </>
        }
    }
}

impl NfsHosts {
    fn error_line(&self) -> Html {
        match &self.common.error {
            None => html! {},
            Some(error) => html! {
                <div class="alert alert-danger mt-3">{"Error: "}{error.to_string()}</div>
            },
        }
    }

    fn table(&self) -> Html {
        let empty = match &self.hosts {
            None => Some("Loading..."),
            Some(hosts) if hosts.is_empty() => Some(EMPTY),
            Some(_) => None,
        };
        html! {
            <div class="table-responsive">
                <table class="table">
                    <thead>
                        <tr>
                            <th>{"Host"}</th>
                            <th>{"Account"}</th>
                            <th>{"Address"}</th>
                            <th>{"Last seen"}</th>
                            <th>{"Revision"}</th>
                        </tr>
                    </thead>
                    <tbody>
                        {match empty {
                            Some(EMPTY) => html! {
                                <tr>
                                    <td colspan="5" class="text-muted" title={EMPTY_HOVER}>
                                        {EMPTY}{" "}
                                        <a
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
                        {for self.hosts.iter().flatten().map(host_rows)}
                    </tbody>
                </table>
            </div>
        }
    }
}

fn host_rows(host: &Host) -> Html {
    let address = host.address.clone().unwrap_or_default();
    html! {
        <>
            <tr>
                <td>{&host.name}</td>
                <td>{&host.account}</td>
                <td>{address}</td>
                <td>{seen(&host.last_seen)}</td>
                <td>{&host.revision}</td>
            </tr>
            {for host.shares.iter().map(|share| html! {
                <tr class="text-muted">
                    <td class="ps-4">{&share.name}</td>
                    <td colspan="3"><code>{&share.pseudo}</code></td>
                    <td>{acl_word(share.acl)}</td>
                </tr>
            })}
        </>
    }
}

fn seen(when: &DateTime<Utc>) -> String {
    when.naive_local().format("%Y-%m-%d %H:%M").to_string()
}

fn acl_word(acl: bool) -> &'static str {
    if acl { "ACL" } else { "no ACL" }
}

#[cfg(test)]
mod tests {
    use super::acl_word;

    #[test]
    fn a_share_with_an_acl_says_so() {
        assert_eq!(acl_word(true), "ACL");
        assert_eq!(acl_word(false), "no ACL");
    }
}
