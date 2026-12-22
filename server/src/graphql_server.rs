use crate::auth_service::{check_if_token_is_valid, session_mfa};
use crate::tcp_server::AppState;
use actix_web::FromRequest;
use actix_web::HttpMessage;
use actix_web::{Error, HttpRequest, HttpResponse, error::JsonPayloadError, web};
use actix_web_httpauth::extractors::bearer::BearerAuth;
use juniper::{
    Definition, OperationType, ScalarValue, SchemaType,
    http::{
        GraphQLBatchRequest, GraphQLRequest, graphiql::graphiql_source,
        playground::playground_source,
    },
};
use lldap_domain_handlers::enforcement::{mfa_can_be_on, policy_cache};
use lldap_domain_handlers::handler::BackendHandler;
use lldap_domain_handlers::logging::{Protocol, current_request, with_actor, with_request};
use lldap_graphql_server::{
    api::{Context, FullHandler, query_schema, schema},
    mutation::Mutation,
    query::Query,
};

struct GraphQLSchemas<Handler: FullHandler> {
    full: juniper::RootNode<
        Query<Handler>,
        Mutation<Handler>,
        juniper::EmptySubscription<Context<Handler>>,
    >,
    query: juniper::RootNode<
        Query<Handler>,
        juniper::EmptyMutation<Context<Handler>>,
        juniper::EmptySubscription<Context<Handler>>,
    >,
}

async fn graphiql_route() -> Result<HttpResponse, Error> {
    let html = graphiql_source("/api/graphql", None);
    Ok(HttpResponse::Ok()
        .content_type("text/html; charset=utf-8")
        .body(html))
}
async fn playground_route() -> Result<HttpResponse, Error> {
    let html = playground_source("/api/graphql", None);
    Ok(HttpResponse::Ok()
        .content_type("text/html; charset=utf-8")
        .body(html))
}

#[derive(serde::Deserialize, Clone, PartialEq, Debug)]
struct GetGraphQLRequest {
    query: String,
    #[serde(rename = "operationName")]
    operation_name: Option<String>,
    variables: Option<String>,
}

impl<S> TryFrom<GetGraphQLRequest> for GraphQLRequest<S>
where
    S: ScalarValue,
{
    type Error = serde_json::Error;

    fn try_from(get_req: GetGraphQLRequest) -> Result<Self, Self::Error> {
        let GetGraphQLRequest {
            query,
            operation_name,
            variables,
        } = get_req;
        let variables = variables.map(|s| serde_json::from_str(&s)).transpose()?;
        Ok(Self::new(query, operation_name, variables))
    }
}

fn get_refuses_operation<S: ScalarValue>(
    query: &str,
    operation_name: Option<&str>,
    schema: &SchemaType<S>,
) -> bool {
    let Ok(document) = juniper::parser::parse_document_source::<S>(query, schema) else {
        return true;
    };
    let operations: Vec<_> = document
        .iter()
        .filter_map(|def| match def {
            Definition::Operation(op) => Some(op),
            Definition::Fragment(_) => None,
        })
        .collect();
    let selected = if let Some(wanted) = operation_name {
        operations
            .into_iter()
            .find(|op| op.item.name.as_ref().map(|name| name.item) == Some(wanted))
    } else if operations.len() == 1 {
        Some(operations[0])
    } else {
        None
    };
    let Some(op) = selected else {
        return true;
    };
    matches!(
        op.item.operation_type,
        OperationType::Mutation | OperationType::Subscription
    )
}

/// Actix GraphQL Handler for GET requests
pub async fn get_graphql_handler<Query, Mutation, Subscription, CtxT, S>(
    schema: &juniper::RootNode<Query, Mutation, Subscription, S>,
    context: &CtxT,
    req: HttpRequest,
) -> Result<HttpResponse, Error>
where
    Query: juniper::GraphQLTypeAsync<S, Context = CtxT>,
    Query::TypeInfo: Sync,
    Mutation: juniper::GraphQLTypeAsync<S, Context = CtxT>,
    Mutation::TypeInfo: Sync,
    Subscription: juniper::GraphQLSubscriptionType<S, Context = CtxT>,
    Subscription::TypeInfo: Sync,
    CtxT: Sync,
    S: ScalarValue + Send + Sync,
{
    let get_req = web::Query::<GetGraphQLRequest>::from_query(req.query_string())?;
    let req = GraphQLRequest::try_from(get_req.into_inner())
        .map_err(actix_web::error::ErrorBadRequest)?;
    if get_refuses_operation(&req.query, req.operation_name.as_deref(), &schema.schema) {
        return Ok(HttpResponse::BadRequest()
            .content_type("application/json")
            .body(
                r#"{"data":null,"errors":[{"message":"Only a single query operation is accepted over GET"}]}"#,
            ));
    }
    let gql_response = req.execute(schema, context).await;
    let body_response = serde_json::to_string(&gql_response)?;
    let mut response = match gql_response.is_ok() {
        true => HttpResponse::Ok(),
        false => HttpResponse::BadRequest(),
    };
    Ok(response
        .content_type("application/json")
        .body(body_response))
}

/// Actix GraphQL Handler for POST requests
pub async fn post_graphql_handler<Query, Mutation, Subscription, CtxT, S>(
    schema: &juniper::RootNode<Query, Mutation, Subscription, S>,
    context: &CtxT,
    req: HttpRequest,
    mut payload: actix_http::Payload,
) -> Result<HttpResponse, Error>
where
    Query: juniper::GraphQLTypeAsync<S, Context = CtxT>,
    Query::TypeInfo: Sync,
    Mutation: juniper::GraphQLTypeAsync<S, Context = CtxT>,
    Mutation::TypeInfo: Sync,
    Subscription: juniper::GraphQLSubscriptionType<S, Context = CtxT>,
    Subscription::TypeInfo: Sync,
    CtxT: Sync,
    S: ScalarValue + Send + Sync,
{
    let req = match req.content_type() {
        "application/json" => {
            let body = String::from_request(&req, &mut payload).await?;
            serde_json::from_str::<GraphQLBatchRequest<S>>(&body)
                .map_err(JsonPayloadError::Deserialize)
        }
        "application/graphql" => {
            let body = String::from_request(&req, &mut payload).await?;
            Ok(GraphQLBatchRequest::Single(GraphQLRequest::new(
                body, None, None,
            )))
        }
        _ => Err(JsonPayloadError::ContentType),
    }?;
    let gql_batch_response = req.execute(schema, context).await;
    let gql_response = serde_json::to_string(&gql_batch_response)?;
    let mut response = match gql_batch_response.is_ok() {
        true => HttpResponse::Ok(),
        false => HttpResponse::BadRequest(),
    };
    Ok(response.content_type("application/json").body(gql_response))
}

async fn graphql_route<
    Handler: crate::tcp_backend_handler::TcpBackendHandler
        + BackendHandler
        + lldap_opaque_handler::OpaqueHandler
        + Clone,
>(
    req: actix_web::HttpRequest,
    payload: actix_web::web::Payload,
    data: web::Data<AppState<Handler>>,
    schemas: web::Data<GraphQLSchemas<Handler>>,
) -> Result<HttpResponse, Error> {
    let mut inner_payload = payload.into_inner();
    let meta = current_request().with_protocol(Protocol::Graphql);
    with_request(meta, async {
        let bearer = BearerAuth::from_request(&req, &mut inner_payload).await?;
        let validation_result = check_if_token_is_valid(&data, bearer.token()).await?;
        let actor = validation_result.user.clone();
        let (mfa_policy, mfa_enrollment_pending) = session_mfa(&data, &actor).await?;
        let context = Context::<Handler> {
            handler: data.backend_handler.clone(),
            validation_result,
            mfa_policy,
            mfa_enrollment_pending,
            mfa_group_protected: mfa_can_be_on(data.mfa_policy, policy_cache()),
            keycloak: data.keycloak.clone(),
        };
        let context = &context;
        with_actor(Some(actor), async {
            match *req.method() {
                actix_http::Method::POST => {
                    post_graphql_handler(&schemas.full, context, req, inner_payload).await
                }
                actix_http::Method::GET => get_graphql_handler(&schemas.query, context, req).await,
                _ => Err(actix_web::error::UrlGenerationError::ResourceNotFound.into()),
            }
        })
        .await
    })
    .await
}

pub fn configure_endpoint<Backend>(cfg: &mut web::ServiceConfig)
where
    Backend: crate::tcp_backend_handler::TcpBackendHandler
        + BackendHandler
        + lldap_opaque_handler::OpaqueHandler
        + Clone
        + 'static,
{
    let json_config = web::JsonConfig::default()
        .limit(4096)
        .error_handler(|err, _req| {
            // create custom error response
            log::error!("API error: {}", err);
            let msg = err.to_string();
            actix_web::error::InternalError::from_response(
                err,
                HttpResponse::BadRequest().body(msg),
            )
            .into()
        });
    cfg.app_data(json_config);
    cfg.app_data(web::Data::new(GraphQLSchemas {
        full: schema::<Backend>(),
        query: query_schema::<Backend>(),
    }));
    cfg.app_data(web::PayloadConfig::new(1 << 24)); // Max payload size: 16MB, allows for a 12MB image.
    cfg.service(
        web::resource("/graphql")
            .route(web::post().to(graphql_route::<Backend>))
            .route(web::get().to(graphql_route::<Backend>)),
    );
    cfg.service(web::resource("/graphql/playground").route(web::get().to(playground_route)));
    cfg.service(web::resource("/graphql/graphiql").route(web::get().to(graphiql_route)));
}

#[cfg(test)]
mod tests {
    use super::get_refuses_operation;
    use super::query_schema;
    use juniper::DefaultScalarValue;
    use lldap_sql_backend_handler::SqlBackendHandler;

    fn refuses(query: &str, operation_name: Option<&str>) -> bool {
        let root = query_schema::<SqlBackendHandler>();
        get_refuses_operation::<DefaultScalarValue>(query, operation_name, &root.schema)
    }

    #[test]
    fn get_operation_refusal() {
        let mixed = "query Q { __typename } mutation M { __typename }";
        assert!(refuses(mixed, Some("M")));
        assert!(!refuses(mixed, Some("Q")));
        assert!(!refuses("{ __typename }", None));
        assert!(refuses("mutation { __typename }", None));
        assert!(refuses("subscription S { __typename }", None));
        assert!(refuses(mixed, None));
        assert!(refuses(mixed, Some("Nope")));
        assert!(refuses("this is not graphql", None));
    }
}
