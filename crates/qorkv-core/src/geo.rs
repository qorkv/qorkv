//! Pure-Rust, `#![forbid(unsafe_code)]` GeoSpatial Index (`GEOADD`, `GEODIST`, `GEOSEARCH`).
//!
//! Uses WGS-84 bounds validation and exact Haversine spherical distance for sub-millisecond
//! store, warehouse, branch, and courier proximity queries.

use crate::CoreError;
use hashbrown::HashMap;
use serde::Serialize;

const EARTH_RADIUS_KM: f64 = 6_372.797_560_856;

#[derive(Debug, Clone, Copy)]
struct GeoPoint {
    lon: f64,
    lat: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct GeoMatch {
    pub member: String,
    pub distance_km: f64,
    pub lon: f64,
    pub lat: f64,
}

#[derive(Default)]
pub struct GeoStore {
    indexes: HashMap<String, HashMap<String, GeoPoint>>,
}

impl GeoStore {
    pub fn add(&mut self, key: &str, lon: f64, lat: f64, member: &str) -> Result<bool, CoreError> {
        validate_coords(lon, lat)?;
        let idx = self.indexes.entry(key.to_string()).or_default();
        let is_new = idx
            .insert(member.to_string(), GeoPoint { lon, lat })
            .is_none();
        Ok(is_new)
    }

    pub fn dist_km(&self, key: &str, m1: &str, m2: &str) -> Option<f64> {
        let idx = self.indexes.get(key)?;
        let p1 = idx.get(m1)?;
        let p2 = idx.get(m2)?;
        Some(haversine_km(p1.lat, p1.lon, p2.lat, p2.lon))
    }

    pub fn search_radius(
        &self,
        key: &str,
        lon: f64,
        lat: f64,
        radius_km: f64,
        limit: usize,
    ) -> Result<Vec<GeoMatch>, CoreError> {
        validate_coords(lon, lat)?;
        if !radius_km.is_finite() || radius_km < 0.0 {
            return Err(CoreError::Codec(
                "radius must be a non-negative finite number".into(),
            ));
        }
        let Some(idx) = self.indexes.get(key) else {
            return Ok(Vec::new());
        };
        let mut hits: Vec<GeoMatch> = idx
            .iter()
            .filter_map(|(member, p)| {
                let d = haversine_km(lat, lon, p.lat, p.lon);
                if d <= radius_km {
                    Some(GeoMatch {
                        member: member.clone(),
                        distance_km: (d * 1000.0).round() / 1000.0,
                        lon: p.lon,
                        lat: p.lat,
                    })
                } else {
                    None
                }
            })
            .collect();
        hits.sort_by(|a, b| a.distance_km.total_cmp(&b.distance_km));
        hits.truncate(limit.clamp(1, 500));
        Ok(hits)
    }
}

fn validate_coords(lon: f64, lat: f64) -> Result<(), CoreError> {
    if !lon.is_finite()
        || !lat.is_finite()
        || !(-180.0..=180.0).contains(&lon)
        || !(-85.05112878..=85.05112878).contains(&lat)
    {
        return Err(CoreError::Codec("invalid WGS-84 longitude/latitude".into()));
    }
    Ok(())
}

fn haversine_km(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    let d_lat = (lat2 - lat1).to_radians();
    let d_lon = (lon2 - lon1).to_radians();
    let a = (d_lat / 2.0).sin().powi(2)
        + lat1.to_radians().cos() * lat2.to_radians().cos() * (d_lon / 2.0).sin().powi(2);
    2.0 * EARTH_RADIUS_KM * a.sqrt().asin()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geospatial_add_dist_and_radius_search() {
        let mut g = GeoStore::default();
        // Istanbul Kadikoy & Besiktas & Ankara
        assert!(g.add("stores", 29.0289, 40.9903, "kadikoy").unwrap());
        assert!(g.add("stores", 29.0070, 41.0422, "besiktas").unwrap());
        assert!(g.add("stores", 32.8597, 39.9334, "ankara").unwrap());

        let d = g.dist_km("stores", "kadikoy", "besiktas").unwrap();
        assert!(d > 4.0 && d < 8.0, "expected ~6km, got {d}");

        let near = g.search_radius("stores", 29.02, 41.01, 15.0, 10).unwrap();
        assert_eq!(near.len(), 2);
        assert!(near.iter().all(|m| m.member != "ankara"));
    }
}
