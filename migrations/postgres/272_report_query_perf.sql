-- 报表查询性能优化：
-- shared_access_findings 为近纯追加写入表，默认 autovacuum_vacuum_insert_scale_factor=0.2
-- 导致数十万行规模下数日才触发一次 VACUUM，今日写入行 Visibility Map 长期未置位，
-- shared_findings_report_cov 的 Index Only Scan 退化为 100% 随机读堆页（机械盘冷读 >15s 超时）。
-- 下调插入触发阈值，持续保持 Visibility Map 新鲜度，确保报表窗口查询稳定命中纯索引扫描。

ALTER TABLE shared_access_findings SET (
  autovacuum_vacuum_insert_scale_factor = 0.01,
  autovacuum_vacuum_insert_threshold = 500
);
