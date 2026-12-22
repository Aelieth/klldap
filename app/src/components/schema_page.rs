use crate::{
    components::{
        fragments::attribute_schema::{friendly_name, render_attribute_name},
        modal_dialog::ModalDialog,
        router::{AppRoute, Link},
        search::SearchControls,
        status_modal::StatusModal,
        table_bulk_selection::TableBulkSelection,
        table_columns::{ColAction, ColSpec, SELECT_COL_WIDTH, STATUS_COL_WIDTH, TableColumns},
        table_pager::{PageAction, Pager},
        table_sort::{Sort, compare_cells, compare_flags, status_header},
        toolbar::{page_title, tab_button, tab_row, toolbar},
    },
    infra::{
        attributes::resolve_attribute_description,
        common_component::{CommonComponent, CommonComponentParts},
        modal::ModalHandle,
        queries::{
            GetGroupAttributesSchema, GetUserAttributesSchema, get_group_attributes_schema,
            get_user_attributes_schema,
        },
    },
};
use anyhow::Result;
use graphql_client::GraphQLQuery;
use std::cmp::Ordering;
use yew::prelude::*;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/delete_user_attribute.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct DeleteUserAttributeQuery;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/delete_group_attribute.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct DeleteGroupAttributeQuery;

/// Whose attributes a schema page lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SchemaKind {
    User,
    Group,
}

impl SchemaKind {
    fn noun(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Group => "group",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::User => "User schema",
            Self::Group => "Group schema",
        }
    }

    fn create_route(self) -> AppRoute {
        match self {
            Self::User => AppRoute::CreateUserAttribute,
            Self::Group => AppRoute::CreateGroupAttribute,
        }
    }

    fn table_id(self) -> &'static str {
        match self {
            Self::User => "user-schema",
            Self::Group => "group-schema",
        }
    }

    fn col_specs(self) -> &'static [ColSpec] {
        const USER: [ColSpec; 6] = [
            ColSpec::fixed(SELECT_COL_WIDTH),
            ColSpec::fixed(STATUS_COL_WIDTH),
            ColSpec::flex("name", 480, 180),
            ColSpec::resizable("type", 180, 100),
            ColSpec::resizable("editable", 128, 90),
            ColSpec::resizable("visible", 128, 90),
        ];
        const GROUP: [ColSpec; 5] = [
            ColSpec::fixed(SELECT_COL_WIDTH),
            ColSpec::fixed(STATUS_COL_WIDTH),
            ColSpec::flex("name", 608, 180),
            ColSpec::resizable("type", 180, 100),
            ColSpec::resizable("visible", 128, 90),
        ];
        match self {
            Self::User => &USER,
            Self::Group => &GROUP,
        }
    }

    /// Only a user's attributes can be marked as editable by the user.
    fn columns(self) -> &'static [(Column, &'static str)] {
        const USER: [(Column, &str); 4] = [
            (Column::Name, "Attribute name"),
            (Column::Type, "Type"),
            (Column::Editable, "Editable"),
            (Column::Visible, "Visible"),
        ];
        const GROUP: [(Column, &str); 3] = [USER[0], USER[1], USER[3]];
        match self {
            Self::User => &USER,
            Self::Group => &GROUP,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Hardcoded,
    Custom,
}

impl Tab {
    /// The fields the search offers: only built-in attributes have aliases.
    pub fn fields(self) -> &'static [&'static str] {
        match self {
            Self::Hardcoded => &["Attribute name", "Alias", "Type"],
            Self::Custom => &["Attribute name", "Type"],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Column {
    Name,
    Type,
    Editable,
    Visible,
}

/// One attribute of either schema, as the table reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attr {
    pub name: String,
    pub aliases: Vec<String>,
    /// The type as shown: `String`, or `List<String>` for a list.
    pub kind: String,
    pub editable: bool,
    pub visible: bool,
    pub hardcoded: bool,
}

impl Attr {
    /// Whether the attribute holds `term` (lower case) in the search field named `field`.
    pub fn matches(&self, field: &str, term: &str) -> bool {
        let held = match field {
            "Attribute name" => friendly_name(&self.name),
            "Alias" => self.aliases.join(", "),
            "Type" => self.kind.clone(),
            _ => return true,
        };
        held.to_lowercase().contains(term)
    }

    /// The order of two attributes under `sort`; those that tie stand by name.
    pub fn compare(&self, other: &Self, sort: Sort<Column>) -> Ordering {
        let order = match sort.key {
            Column::Name => compare_cells(&self.name, &other.name, sort),
            Column::Type => compare_cells(&self.kind, &other.kind, sort),
            Column::Editable => compare_flags(self.editable, other.editable, sort),
            Column::Visible => compare_flags(self.visible, other.visible, sort),
        };
        order.then_with(|| self.name.cmp(&other.name))
    }
}

/// What the pop-up says once every delete has answered, and whether all of them went through.
pub fn deleted_words(noun: &str, deleted: &[String], failed: &[String]) -> (String, bool) {
    let plural = |n: usize| if n == 1 { "" } else { "s" };
    let done = format!(
        "Deleted {noun} attribute{}: {}",
        plural(deleted.len()),
        deleted.join(", ")
    );
    match (deleted.is_empty(), failed.is_empty()) {
        (_, true) => (done, true),
        (true, false) => (format!("Not deleted: {}", failed.join("; ")), false),
        (false, false) => (format!("{done}. Not deleted: {}", failed.join("; ")), false),
    }
}

#[derive(Properties, Clone, PartialEq, Eq)]
pub struct Props {
    pub kind: SchemaKind,
}

pub struct SchemaPage {
    common: CommonComponentParts<Self>,
    attributes: Option<Vec<Attr>>,
    tab: Tab,
    search_field: String,
    search_term: String,
    sort: Sort<Column>,
    selection: TableBulkSelection<String>,
    pager: Pager,
    columns: TableColumns,
    modal: ModalHandle,
    /// Deletes asked for and not yet answered, then what each answered.
    pending: usize,
    deleted: Vec<String>,
    failed: Vec<String>,
    status: Option<(String, bool)>,
}

pub enum Msg {
    UserSchema(Result<get_user_attributes_schema::ResponseData>),
    GroupSchema(Result<get_group_attributes_schema::ResponseData>),
    Tab(Tab),
    SearchField(String),
    SearchTerm(String),
    Sort(Column),
    Page(PageAction),
    Columns(ColAction),
    Toggle(String),
    ToggleAll,
    AskDelete,
    DismissModal,
    ConfirmDelete,
    Deleted(String, Result<()>),
    DismissStatus,
}

impl CommonComponent<SchemaPage> for SchemaPage {
    fn handle_msg(
        &mut self,
        ctx: &Context<Self>,
        msg: <Self as Component>::Message,
    ) -> Result<bool> {
        match msg {
            Msg::UserSchema(schema) => {
                let attributes = schema?.schema.user_schema.attributes.into_iter();
                let attrs = attributes.map(|a| Attr {
                    kind: kind_words(&a.attribute_type.to_string(), a.is_list),
                    name: a.name,
                    aliases: a.aliases,
                    editable: a.is_editable,
                    visible: a.is_visible,
                    hardcoded: a.is_hardcoded,
                });
                self.attributes = Some(attrs.collect());
            }
            Msg::GroupSchema(schema) => {
                let attributes = schema?.schema.group_schema.attributes.into_iter();
                let attrs = attributes.map(|a| Attr {
                    kind: kind_words(&a.attribute_type.to_string(), a.is_list),
                    name: a.name,
                    aliases: a.aliases,
                    editable: a.is_editable,
                    visible: a.is_visible,
                    hardcoded: a.is_hardcoded,
                });
                self.attributes = Some(attrs.collect());
            }
            Msg::Tab(tab) => {
                self.tab = tab;
                self.pager.reset();
                if !tab.fields().contains(&self.search_field.as_str()) {
                    self.search_field = tab.fields()[0].to_owned();
                }
            }
            Msg::SearchField(field) => {
                self.search_field = field;
                self.pager.reset();
            }
            Msg::SearchTerm(term) => {
                self.search_term = term;
                self.pager.reset();
            }
            Msg::Sort(column) => {
                self.sort = self.sort.clicked(column);
                self.pager.reset();
            }
            Msg::Page(action) => {
                let total = self.shown().len();
                self.pager.apply(action, total);
            }
            Msg::Columns(action) => return Ok(self.columns.apply(action)),
            Msg::Toggle(name) => self.selection.toggle(name),
            Msg::ToggleAll => {
                let shown = self.shown();
                let visible: Vec<String> = self
                    .pager
                    .slice(&shown)
                    .iter()
                    .map(|a| a.name.clone())
                    .collect();
                self.selection.toggle_all(&visible);
            }
            Msg::AskDelete => {
                if self.selection.selected.is_empty() || self.pending > 0 {
                    return Ok(false);
                }
                self.modal.show();
            }
            Msg::DismissModal => self.modal.hide(),
            Msg::ConfirmDelete => {
                self.modal.hide();
                self.common.error = None;
                self.deleted.clear();
                self.failed.clear();
                self.pending = self.selection.selected.len();
                for name in self.selection.selected.clone() {
                    self.delete(ctx, name);
                }
            }
            Msg::Deleted(name, answer) => {
                match answer {
                    Ok(()) => {
                        if let Some(attributes) = &mut self.attributes {
                            attributes.retain(|a| a.name != name);
                        }
                        self.deleted.push(name);
                    }
                    Err(e) => self.failed.push(format!("{name}: {e}")),
                }
                self.pending = self.pending.saturating_sub(1);
                if self.pending == 0 {
                    self.selection.clear();
                    let noun = ctx.props().kind.noun();
                    self.status = Some(deleted_words(noun, &self.deleted, &self.failed));
                }
            }
            Msg::DismissStatus => self.status = None,
        }
        Ok(true)
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

/// An attribute's type as the table shows it.
fn kind_words(kind: &str, is_list: bool) -> String {
    match is_list {
        true => format!("List<{kind}>"),
        false => kind.to_owned(),
    }
}

impl Component for SchemaPage {
    type Message = Msg;
    type Properties = Props;

    fn create(ctx: &Context<Self>) -> Self {
        let mut page = Self {
            common: CommonComponentParts::<Self>::create(),
            attributes: None,
            tab: Tab::Hardcoded,
            search_field: Tab::Hardcoded.fields()[0].to_owned(),
            search_term: String::new(),
            sort: Sort::ascending(Column::Name),
            selection: TableBulkSelection::default(),
            pager: Pager::default(),
            columns: TableColumns::load(ctx.props().kind.table_id()),
            modal: ModalHandle::new(),
            pending: 0,
            deleted: Vec::new(),
            failed: Vec::new(),
            status: None,
        };
        match ctx.props().kind {
            SchemaKind::User => page.common.call_graphql::<GetUserAttributesSchema, _>(
                ctx,
                get_user_attributes_schema::Variables {},
                Msg::UserSchema,
                "Error trying to fetch user schema",
            ),
            SchemaKind::Group => page.common.call_graphql::<GetGroupAttributesSchema, _>(
                ctx,
                get_group_attributes_schema::Variables {},
                Msg::GroupSchema,
                "Error trying to fetch group schema",
            ),
        }
        page
    }

    fn rendered(&mut self, _: &Context<Self>, first_render: bool) {
        self.modal.init_on_first_render(first_render);
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Self::Message) -> bool {
        CommonComponentParts::<Self>::update(self, ctx, msg)
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let kind = ctx.props().kind;
        let custom = self.tab == Tab::Custom;
        let tab = |tab: Tab, label: &str| {
            tab_button(
                label,
                self.tab == tab,
                link.callback(move |_| Msg::Tab(tab)),
            )
        };
        let lead = tab_row(html! {
          <>
            {tab(Tab::Hardcoded, "Hardcoded")}
            {tab(Tab::Custom, "User-defined")}
          </>
        });
        let controls = html! {
          <>
            { if custom { html! {
              <div class="col-auto">
                <Link classes="btn btn-primary" to={kind.create_route()}>
                  <i class="bi-plus-circle me-2" aria-hidden="true"></i>
                  {" Create an attribute"}
                </Link>
              </div>
            }} else { html! {} }}
            <SearchControls
              after_lead=true
              search_field={self.search_field.clone()}
              search_term={self.search_term.clone()}
              search_fields={self.tab.fields().iter().map(|f| (*f).to_owned()).collect::<Vec<_>>()}
              on_search_field_changed={link.callback(Msg::SearchField)}
              on_search_term_changed={link.callback(Msg::SearchTerm)} />
          </>
        };
        let count = self.selection.selected.len();
        html! {
          <div>
            {page_title(kind.title(), html! {})}
            {toolbar(lead, controls)}
            {self.view_table(ctx)}
            { if custom { html! {
              <div class="row justify-content-start mt-3">
                <div class="col-auto">
                  <button type="button" class="btn btn-danger"
                    disabled={count == 0 || self.pending > 0}
                    onclick={link.callback(|_| Msg::AskDelete)}>
                    <i class="bi-x-circle-fill me-2" aria-hidden="true"></i>
                    { match count {
                        0 | 1 => "Delete attribute".to_owned(),
                        n => format!("Delete {n} attributes"),
                    } }
                  </button>
                </div>
              </div>
            }} else { html! {} }}
            { match &self.common.error {
                Some(e) => html! { <div class="alert alert-danger mt-3">{"Error: "}{e.to_string()}</div> },
                None => html! {},
            } }
            {self.view_delete_modal(ctx)}
            { match &self.status {
                Some((message, ok)) => html! {
                  <StatusModal message={message.clone()} is_success={*ok}
                    on_dismiss={link.callback(|_| Msg::DismissStatus)} />
                },
                None => html! {},
            } }
          </div>
        }
    }
}

impl SchemaPage {
    fn delete(&mut self, ctx: &Context<Self>, name: String) {
        let asked = name.clone();
        match ctx.props().kind {
            SchemaKind::User => self.common.call_graphql::<DeleteUserAttributeQuery, _>(
                ctx,
                delete_user_attribute_query::Variables { name },
                move |answer| Msg::Deleted(asked.clone(), answer.map(|_| ())),
                "Error trying to delete user attribute",
            ),
            SchemaKind::Group => self.common.call_graphql::<DeleteGroupAttributeQuery, _>(
                ctx,
                delete_group_attribute_query::Variables { name },
                move |answer| Msg::Deleted(asked.clone(), answer.map(|_| ())),
                "Error trying to delete group attribute",
            ),
        }
    }

    /// The attributes of the tab on show, searched and sorted. The table and "select all" both
    /// read this one list.
    fn shown(&self) -> Vec<&Attr> {
        let term = self.search_term.trim().to_lowercase();
        let hardcoded = self.tab == Tab::Hardcoded;
        let attributes = self.attributes.iter().flatten();
        let mut shown: Vec<&Attr> = attributes
            .filter(|a| a.hardcoded == hardcoded)
            .filter(|a| term.is_empty() || a.matches(&self.search_field, &term))
            .collect();
        shown.sort_by(|a, b| a.compare(b, self.sort));
        shown
    }

    /// The rows carry no key: Yew 0.19 misplaces keyed rows when a sort reorders them.
    fn view_table(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let columns = ctx.props().kind.columns();
        let specs = ctx.props().kind.col_specs();
        let custom = self.tab == Tab::Custom;
        let shown = self.shown();
        let total = shown.len();
        let visible = self.pager.slice(&shown);
        let names: Vec<String> = visible.iter().map(|a| a.name.clone()).collect();
        let on_sort = link.callback(Msg::Sort);
        let on_col = link.callback(Msg::Columns);
        let empty = match (&self.attributes, shown.is_empty()) {
            (None, _) => Some("Loading..."),
            (Some(_), false) => None,
            (Some(_), true) if !self.search_term.trim().is_empty() => Some("No attribute matches."),
            (Some(_), true) if custom => Some("No user-defined attributes yet."),
            (Some(_), true) => Some("No attributes."),
        };
        let mark = |on: bool| match on {
            true => html! { <i class="bi-check-lg" role="img" aria-label="yes"></i> },
            false => html! { <span class="text-muted">{"–"}</span> },
        };
        let row = |a: &&Attr| {
            let name = a.name.clone();
            let description = resolve_attribute_description(&a.name, &a.aliases);
            html! {
              <tr>
                <td class="select-col">
                  { if custom { html! {
                    <input type="checkbox" aria-label={format!("Select {}", a.name)}
                      checked={self.selection.is_selected(&a.name)}
                      onclick={link.callback(move |_| Msg::Toggle(name.clone()))} />
                  }} else { html! {} }}
                </td>
                <td class="status-col">
                  { if a.hardcoded { html! {
                    <i class="bi-lock-fill text-secondary" role="img" aria-label="Built in" title="Built in"></i>
                  }} else { html! {} }}
                </td>
                <td class="tbl-col-multiline">
                  {render_attribute_name(a.hardcoded, &description)}
                </td>
                <td title={a.kind.clone()}>{&a.kind}</td>
                { for columns.iter().filter_map(|(column, _)| match column {
                    Column::Editable => Some(html! { <td>{mark(a.editable)}</td> }),
                    Column::Visible => Some(html! { <td>{mark(a.visible)}</td> }),
                    Column::Name | Column::Type => None,
                }) }
              </tr>
            }
        };
        html! {
          <>
          <div class="table-responsive">
            <table class="table table-hover tbl-cols" style={self.columns.table_style(specs)}>
              {self.columns.colgroup(specs)}
              <thead>
                <tr>
                  <th class="select-col">
                    // The built-in tab keeps the box's room, so the columns do not shift.
                    { if custom { html! {
                      <input type="checkbox" aria-label="Select all"
                        checked={self.selection.all_selected(&names)}
                        onclick={link.callback(|_| Msg::ToggleAll)} />
                    }} else { html! {
                      <input type="checkbox" class="invisible" disabled=true aria-hidden="true" />
                    }}}
                  </th>
                  {status_header()}
                  { for columns.iter().enumerate().map(|(i, (column, label))| {
                      self.columns.sort_header(
                          specs[i + 2],
                          (label, None, *column),
                          self.sort,
                          &on_sort,
                          &on_col,
                          "",
                      )
                  }) }
                </tr>
              </thead>
              <tbody>
                { match empty {
                    Some(text) => html! {
                      <tr><td colspan={(columns.len() + 2).to_string()} class="text-muted">{text}</td></tr>
                    },
                    None => html! {},
                } }
                { for visible.iter().map(row) }
              </tbody>
            </table>
          </div>
          { if self.attributes.is_some() {
              self.pager.view(total, &link.callback(Msg::Page))
          } else { html! {} } }
          </>
        }
    }

    fn view_delete_modal(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let noun = ctx.props().kind.noun();
        let count = self.selection.selected.len();
        let (many, yes) = match count {
            1 => ("attribute", "Yes, delete it"),
            _ => ("attributes", "Yes, delete them"),
        };
        html! {
          <ModalDialog
            id="deleteAttributesModal"
            node_ref={self.modal.node_ref()}
            title={format!("Delete {count} {noun} {many}?")}
            on_close={link.callback(|_| Msg::DismissModal)}
            confirm_label={yes}
            on_confirm={link.callback(|_| Msg::ConfirmDelete)}>
            <span>
              {"Are you sure you want to permanently delete "}
              <b>{count}</b>
              {format!(" selected {noun} {many}? This action cannot be undone.")}
            </span>
            <ul class="mt-2 mb-0">
              { for self.selection.selected.iter().map(|name| html! { <li>{name}</li> }) }
            </ul>
          </ModalDialog>
        }
    }
}

#[function_component(ListUserSchema)]
pub fn list_user_schema() -> Html {
    html! { <SchemaPage kind={SchemaKind::User} /> }
}

#[function_component(ListGroupSchema)]
pub fn list_group_schema() -> Html {
    html! { <SchemaPage kind={SchemaKind::Group} /> }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(name: &str, kind: &str, editable: bool) -> Attr {
        Attr {
            name: name.to_owned(),
            aliases: vec![format!("{name}Alias")],
            kind: kind.to_owned(),
            editable,
            visible: true,
            hardcoded: true,
        }
    }

    #[test]
    fn test_attributes_search_by_name_alias_and_type() {
        let mail = attr("mail", "String", true);
        assert!(mail.matches("Attribute name", "mai"));
        assert!(mail.matches("Alias", "mailalias"));
        assert!(!mail.matches("Alias", "surname"));
        assert!(mail.matches("Type", "str"));
        assert!(attr("uidnumber", "Integer", false).matches("Attribute name", "posix uid"));
        assert_eq!(Tab::Custom.fields(), ["Attribute name", "Type"]);
        assert_eq!(kind_words("String", true), "List<String>");
    }

    #[test]
    fn test_attributes_sort_by_a_flag_then_by_name() {
        let rows = [
            attr("uuid", "String", false),
            attr("mail", "String", true),
            attr("avatar", "JpegPhoto", true),
        ];
        let names = |sort: Sort<Column>| {
            let mut order: Vec<&Attr> = rows.iter().collect();
            order.sort_by(|a, b| a.compare(b, sort));
            order.iter().map(|a| a.name.as_str()).collect::<Vec<_>>()
        };
        assert_eq!(
            names(Sort::ascending(Column::Editable)),
            ["avatar", "mail", "uuid"]
        );
        assert_eq!(
            names(Sort::descending(Column::Editable)),
            ["uuid", "avatar", "mail"]
        );
        assert_eq!(
            names(Sort::descending(Column::Name)),
            ["uuid", "mail", "avatar"]
        );
        assert_eq!(SchemaKind::Group.columns().len(), 3);
    }

    #[test]
    fn test_the_pop_up_names_what_was_deleted_and_what_was_not() {
        let names = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            deleted_words("user", &names(&["department"]), &[]),
            ("Deleted user attribute: department".to_owned(), true)
        );
        assert_eq!(
            deleted_words("group", &names(&["a", "b"]), &[]),
            ("Deleted group attributes: a, b".to_owned(), true)
        );
        assert_eq!(
            deleted_words("user", &names(&["a"]), &names(&["b: in use"])),
            (
                "Deleted user attribute: a. Not deleted: b: in use".to_owned(),
                false
            )
        );
        assert_eq!(
            deleted_words("user", &[], &names(&["b: in use"])),
            ("Not deleted: b: in use".to_owned(), false)
        );
    }
}
