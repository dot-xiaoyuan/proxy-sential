-- 恢复 account_identity_session_projection 按 IP 的查询索引。
-- 历史迁移 151 曾创建 account_identity_projection_ip(ip, confirmed_at)，
-- 但在 153_drop_zero_scan_indexes.sql 中因当时共享检测未启用被误删。
-- 共享归属查询 (sharedProjectionMembersSQL) 与网口定位 (locateOutlet) 均按
-- (source, sensor_id, campus_id, access_domain, ip) 查询；缺失 IP 索引时，
-- 会退化为扫描整个主键范围（几十万行/单次 20s+），压垮机械盘随机 IO。
-- 实测单 IP 平均仅 ~5 行，(ip, confirmed_at DESC) 体积紧凑且写放大极低。
-- 现场大表升级前请先以 CREATE INDEX CONCURRENTLY 预建，本迁移保证幂等落账。

CREATE INDEX IF NOT EXISTS account_identity_projection_ip
  ON account_identity_session_projection (ip, confirmed_at DESC);
