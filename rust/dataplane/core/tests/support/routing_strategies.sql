-- Aliases as they were stored before the strategies were merged, in the draft
-- (version 0) and a published version whose prices differ. Read by the SQLite
-- and the Postgres test of that migration.
INSERT INTO metadata_versions (version) VALUES (0), (1);
INSERT INTO providers (version, id, position, attributes) VALUES
    (0, 'cloud', 0, '{"type":"cloud"}'), (0, 'gpu', 1, '{"type":"local"}');
INSERT INTO models (version, name, provider_id, position, attributes) VALUES
    (0, 'dear', 'cloud', 0, '{"input_price":5.0,"output_price":5.0}'),
    (0, 'cheap', 'cloud', 1, '{"input_price":0.5,"output_price":0.5}'),
    (0, 'half', 'cloud', 2, '{"input_price":0.1,"output_price":null}'),
    (0, 'unpriced', 'cloud', 3, '{}'),
    (0, 'box', 'gpu', 4, '{}');
INSERT INTO providers (version, id, position, attributes) VALUES
    (1, 'cloud', 0, '{"type":"cloud"}'), (1, 'gpu', 1, '{"type":"local"}');
INSERT INTO models (version, name, provider_id, position, attributes) VALUES
    (1, 'dear', 'cloud', 0, '{"input_price":0.5,"output_price":0.5}'),
    (1, 'cheap', 'cloud', 1, '{"input_price":5.0,"output_price":5.0}'),
    (1, 'half', 'cloud', 2, '{"input_price":0.1,"output_price":null}'),
    (1, 'unpriced', 'cloud', 3, '{}'),
    (1, 'box', 'gpu', 4, '{}');
INSERT INTO model_aliases (version, name, position, attributes) VALUES
    (0, 'default-fallback', 0, '{"targets":["dear","cheap"],"policy":{"fallback":true}}'),
    (0, 'default-pinned', 1, '{"targets":["dear","cheap"],"policy":{"session_affinity":true}}'),
    (0, 'default-single', 2, '{"targets":["dear","cheap"],"policy":{"fallback":false}}'),
    (0, 'rr-fallback', 3, '{"targets":["dear","cheap"],"routing":"round_robin","policy":{"fallback":true}}'),
    (0, 'rr-single', 4, '{"targets":["dear","cheap"],"routing":"round_robin"}'),
    (0, 'least', 5, '{"targets":["dear","cheap"],"routing":"least_busy"}'),
    (0, 'fastest', 6, '{"targets":["dear","cheap"],"routing":"latency"}'),
    (0, 'cheapest', 7, '{"targets":["unpriced",{"model":"dear","weight":1},"half","cheap","box"],"routing":"cost"}'),
    (0, 'split', 8, '{"targets":[{"model":"dear","weight":3},"cheap"],"routing":"weighted","policy":{"fallback":true}}'),
    (1, 'cheapest', 0, '{"targets":["unpriced",{"model":"dear","weight":1},"half","cheap","box"],"routing":"cost"}');
