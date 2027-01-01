SELECT relname AS "table", pg_total_relation_size(relid) AS total_bytes, pg_size_pretty(pg_total_relation_size(relid)) AS total,
       n_live_tup AS rows, CASE WHEN n_live_tup > 0 THEN pg_total_relation_size(relid) / n_live_tup END AS bytes_per_row
FROM pg_stat_user_tables ORDER BY pg_total_relation_size(relid) DESC LIMIT 12;
SELECT pg_size_pretty(pg_database_size(current_database())) AS database;
