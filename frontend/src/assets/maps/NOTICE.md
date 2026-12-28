# Map Data Notice

`china.json` uses the 31 Chinese province-level features in Natural Earth
v5.1.2 `ne_50m_admin_1_states_provinces`. The properties use the platform's
administrative codes and Natural Earth's Chinese names and label coordinates.
The world geometry is derived from Natural Earth's `ne_10m_admin_0_countries`.
Natural Earth releases its map data into the public domain.

Deployments can supply licensed city and district data in
`regions/<administrative-code>.json` before building the frontend. Vite bundles
these optional GeoJSON files so clients load them from the same origin.
