//! What modules publish for one another while a configuration is built, found by type.

use std::any::{Any, TypeId, type_name};
use std::sync::Arc;

/// The services of one configuration: at most one value per type.
#[derive(Clone, Default)]
pub struct Services {
    entries: Vec<(TypeId, Arc<dyn Any + Send + Sync>)>,
}

impl Services {
    pub fn new() -> Services {
        Services::default()
    }

    /// Services holding `value` alone.
    pub fn of<T: Any + Send + Sync>(value: Arc<T>) -> Services {
        let mut services = Services::new();
        services.insert(value);
        services
    }

    /// Publishes `value`, in place of what was published for its type before.
    pub fn insert<T: Any + Send + Sync>(&mut self, value: Arc<T>) {
        let id = TypeId::of::<T>();
        match self.entries.iter_mut().find(|(known, _)| *known == id) {
            Some((_, held)) => *held = value,
            None => self.entries.push((id, value)),
        }
    }

    pub fn get<T: Any + Send + Sync>(&self) -> Option<Arc<T>> {
        let id = TypeId::of::<T>();
        let (_, value) = self.entries.iter().find(|(known, _)| *known == id)?;
        Arc::clone(value).downcast().ok()
    }

    /// The service of type `T`, or the error a component that cannot do without it reports.
    pub fn require<T: Any + Send + Sync>(&self) -> Result<Arc<T>, String> {
        self.get()
            .ok_or_else(|| format!("{} is not available in this build", type_name::<T>()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_service_is_found_by_its_type_and_replaced() {
        let mut services = Services::of(Arc::new(1u32));
        assert_eq!(services.get::<u32>().as_deref(), Some(&1));
        assert!(services.get::<u64>().is_none());
        services.insert(Arc::new(2u32));
        assert_eq!(services.get::<u32>().as_deref(), Some(&2));
        assert!(services.require::<String>().unwrap_err().contains("String"));
    }
}
