# Multi-site deployment inventory

## Records

- `Site(site_id, region)` is a physical or organisational location.
- `Installation(installation_id, site_id, release_key, environment)` records one deployed release at one site. Many installations may reference the same release.

`DeploymentInventory` validates unique site and installation IDs, requires every installation's site to exist, and stores both collections in canonical order. `releases_for_site` and `sites_for_release` make the snowball direction explicit: one release can be installed at many sites, and one site can run many releases.

## Site impact

`site_impact(inventory, releases, advisories, vex)`:

1. requires every installed release key to exist in the supplied releases, failing closed otherwise;
2. computes the single global impact report;
3. gives each site the findings for its installed releases;
4. records per-status counts and a site receipt committing to the site, installed release keys and its findings.

A release installed at two sites appears in both views with the same global status. Sites with no installations get an empty view. Different sites do not get different global candidates: only their local subsets differ.

## Limits

- An installation is a declaration; the inventory does not detect what is actually running.
- Environment labels do not change impact in this milestone.
- Site receipts are unkeyed commitments, not signed attestations.
- No site-level release decision or lease is computed here; that remains in the governance layer.
