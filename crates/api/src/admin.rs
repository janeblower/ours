//! Admin API endpoints a module serves under `/api/v1/<name>/`, for what only it knows at run time:
//! the binary's API finds them in the services without knowing the module.

use std::sync::Arc;

use ours_json::Value;

use crate::services::Services;

pub trait Endpoints: Send + Sync {
    /// `path` is what follows `/api/v1/<name>/`.
    fn get(&self, path: &str) -> Result<Value, String>;
    fn post(&self, path: &str, body: &Value) -> Result<Value, String>;
}

/// The endpoints of a configuration's modules, by name.
#[derive(Clone, Default)]
pub struct Admin {
    pub endpoints: Vec<(&'static str, Arc<dyn Endpoints>)>,
}

impl Admin {
    /// Adds `endpoints` to those `services` hold, under `name`.
    pub fn add(services: &mut Services, name: &'static str, endpoints: Arc<dyn Endpoints>) {
        let mut admin = services
            .get::<Admin>()
            .map(|admin| (*admin).clone())
            .unwrap_or_default();
        admin.endpoints.retain(|(known, _)| *known != name);
        admin.endpoints.push((name, endpoints));
        services.insert(Arc::new(admin));
    }

    pub fn get(&self, name: &str) -> Option<&Arc<dyn Endpoints>> {
        self.endpoints
            .iter()
            .find(|(known, _)| *known == name)
            .map(|(_, endpoints)| endpoints)
    }
}
