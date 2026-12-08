-- 让标准单机 ingest 管线下的 shared_behavior_signal_events_v1_mv 与
-- shared_behavior_device_model_events_v1_mv 同步解析原生轻量 handshake-sidecar
-- 的 feature_samples（ja3 / user_agent）与 user_agents 数组，使未部署重型 Suricata
-- 的单机节点与流式管线保持一致的 tls_stack / ua_os / device_model 共享判定输入。
-- 口径与 internal/sharedaccess/handshake.go 保持严格一致：handshake-sidecar 中仅以
-- 32 位 ja3 作为 tls_stack，避免同一 ClientHello 的 ja3 与 ja4 同时计入造成假多栈。
DROP VIEW IF EXISTS shared_behavior_device_model_events_v1_mv;
DROP VIEW IF EXISTS shared_behavior_signal_events_v1_mv;

CREATE MATERIALIZED VIEW shared_behavior_signal_events_v1_mv
TO shared_behavior_signal_events_v1 AS
SELECT timestamp,event_id,sensor_id,campus_id,
 JSONExtractString(payload_json,'access_domain') AS access_domain,
 subject_ip,source,
 JSONExtractString(observer_json,'collector_instance_id') AS collector_instance_id,
 feature.1 AS feature_family,feature.2 AS feature_value
FROM normalized_events
ARRAY JOIN arrayDistinct(arrayFilter(item -> item.2!='', arrayConcat(
 [
  tuple('ua_os',multiIf(
   positionCaseInsensitiveUTF8(JSONExtractString(payload_json,'user_agent'),'android')>0,'Android',
   positionCaseInsensitiveUTF8(JSONExtractString(payload_json,'user_agent'),'iphone')>0 OR positionCaseInsensitiveUTF8(JSONExtractString(payload_json,'user_agent'),'ipad')>0,'iOS',
   positionCaseInsensitiveUTF8(JSONExtractString(payload_json,'user_agent'),'windows')>0,'Windows',
   positionCaseInsensitiveUTF8(JSONExtractString(payload_json,'user_agent'),'mac os')>0 OR positionCaseInsensitiveUTF8(JSONExtractString(payload_json,'user_agent'),'macintosh')>0,'macOS',
   positionCaseInsensitiveUTF8(JSONExtractString(payload_json,'user_agent'),'linux')>0,'Linux','')),
  tuple('ttl_path',if(source_event_type='ttl'
   AND JSONExtractInt(payload_json,'ttl') BETWEEN 1 AND 255
   AND (JSONExtractString(flow_json,'direction')='outbound'
    OR (JSONExtractString(flow_json,'direction')='unknown' AND JSONExtractString(payload_json,'neighbor_mac')!='')),
   concat('initial=',toString(multiIf(JSONExtractInt(payload_json,'ttl')<=32,32,JSONExtractInt(payload_json,'ttl')<=64,64,JSONExtractInt(payload_json,'ttl')<=128,128,255)),
    ',hops=',toString(multiIf(JSONExtractInt(payload_json,'ttl')<=32,32,JSONExtractInt(payload_json,'ttl')<=64,64,JSONExtractInt(payload_json,'ttl')<=128,128,255)-JSONExtractInt(payload_json,'ttl')),
    ',observed=',toString(JSONExtractInt(payload_json,'ttl'))),'')),
  tuple('tcp_stack',if(source_event_type='ttl',JSONExtractString(payload_json,'tcp_stack'),'')),
  tuple('tls_stack',if(JSONExtractString(payload_json,'ja4')!='',concat('ja4:',JSONExtractString(payload_json,'ja4')),if(JSONExtractString(payload_json,'ja3')!='',concat('ja3:',JSONExtractString(payload_json,'ja3')),''))),
  tuple('dhcp_stack',if(source_event_type='dhcp' AND JSONExtractString(payload_json,'requested_options')!='',
   hex(MD5(concat(JSONExtractString(payload_json,'vendor_class'),'|',JSONExtractString(payload_json,'requested_options')))),''))
 ],
 arrayMap(s -> tuple('tls_stack', if(JSONExtractString(s,'family')='ja3' AND length(JSONExtractString(s,'value'))=32, concat('ja3:', JSONExtractString(s,'value')), '')),
  if(source_event_type='handshake', JSONExtractArrayRaw(payload_json,'feature_samples'), [])),
 arrayMap(ua -> tuple('ua_os', multiIf(
   positionCaseInsensitiveUTF8(ua,'android')>0,'Android',
   positionCaseInsensitiveUTF8(ua,'iphone')>0 OR positionCaseInsensitiveUTF8(ua,'ipad')>0,'iOS',
   positionCaseInsensitiveUTF8(ua,'windows')>0,'Windows',
   positionCaseInsensitiveUTF8(ua,'mac os')>0 OR positionCaseInsensitiveUTF8(ua,'macintosh')>0,'macOS',
   positionCaseInsensitiveUTF8(ua,'linux')>0,'Linux','')),
  if(source_event_type='handshake', arrayConcat(
   arrayMap(u -> JSONExtractString(u), JSONExtractArrayRaw(payload_json,'user_agents')),
   arrayMap(s -> if(JSONExtractString(s,'family')='user_agent', JSONExtractString(s,'value'), ''), JSONExtractArrayRaw(payload_json,'feature_samples'))
  ), []))
))) AS feature
WHERE subject_ip!='';

CREATE MATERIALIZED VIEW shared_behavior_device_model_events_v1_mv
TO shared_behavior_signal_events_v1 AS
SELECT timestamp,event_id,sensor_id,campus_id,
 JSONExtractString(payload_json,'access_domain') AS access_domain,
 subject_ip,source,
 JSONExtractString(observer_json,'collector_instance_id') AS collector_instance_id,
 'device_model' AS feature_family,
 model_entry AS feature_value
FROM normalized_events
ARRAY JOIN arrayDistinct(arrayFilter(x -> x!='', arrayMap(ua ->
 if(
  multiIf(
   positionCaseInsensitiveUTF8(ua,'android')>0, extract(ua,'(?i)([A-Z0-9][A-Z0-9._-]{3,})[ ]+Build/'),
   match(ua,'iPhone[0-9]+,[0-9]+'), extract(ua,'(iPhone[0-9]+,[0-9]+)'),
   match(ua,'iPad[0-9]+,[0-9]+'), extract(ua,'(iPad[0-9]+,[0-9]+)'),
   '') != '',
  concat(
   multiIf(
    startsWith(multiIf(positionCaseInsensitiveUTF8(ua,'android')>0, extract(ua,'(?i)([A-Z0-9][A-Z0-9._-]{3,})[ ]+Build/'), match(ua,'iPhone[0-9]+,[0-9]+'), extract(ua,'(iPhone[0-9]+,[0-9]+)'), match(ua,'iPad[0-9]+,[0-9]+'), extract(ua,'(iPad[0-9]+,[0-9]+)'), ''),'iPhone')
     OR startsWith(multiIf(positionCaseInsensitiveUTF8(ua,'android')>0, extract(ua,'(?i)([A-Z0-9][A-Z0-9._-]{3,})[ ]+Build/'), match(ua,'iPhone[0-9]+,[0-9]+'), extract(ua,'(iPhone[0-9]+,[0-9]+)'), match(ua,'iPad[0-9]+,[0-9]+'), extract(ua,'(iPad[0-9]+,[0-9]+)'), ''),'iPad'),'Apple',
    positionCaseInsensitiveUTF8(ua,'honor')>0,'Honor',
    positionCaseInsensitiveUTF8(ua,'xiaomi')>0 OR positionCaseInsensitiveUTF8(ua,'redmi')>0,'Xiaomi',
    positionCaseInsensitiveUTF8(ua,'samsung')>0 OR startsWith(multiIf(positionCaseInsensitiveUTF8(ua,'android')>0, extract(ua,'(?i)([A-Z0-9][A-Z0-9._-]{3,})[ ]+Build/'), ''),'GT-'),'Samsung',
    positionCaseInsensitiveUTF8(ua,'huawei')>0,'Huawei',''),
   '|',
   if(match(ua,'iPhone[0-9]+,[0-9]+') OR match(ua,'iPad[0-9]+,[0-9]+'),'iOS','Android'),
   '|',
   if(match(ua,'iPad[0-9]+,[0-9]+'),'tablet','mobile'),
   '|',
   multiIf(
    positionCaseInsensitiveUTF8(ua,'android')>0, extract(ua,'(?i)([A-Z0-9][A-Z0-9._-]{3,})[ ]+Build/'),
    match(ua,'iPhone[0-9]+,[0-9]+'), extract(ua,'(iPhone[0-9]+,[0-9]+)'),
    match(ua,'iPad[0-9]+,[0-9]+'), extract(ua,'(iPad[0-9]+,[0-9]+)'),
    '')
  ),
  ''
 ),
 arrayDistinct(arrayFilter(u -> u!='', arrayConcat(
  if(JSONExtractString(payload_json,'user_agent')!='', [JSONExtractString(payload_json,'user_agent')], []),
  if(source_event_type='handshake', arrayConcat(
   arrayMap(u -> JSONExtractString(u), JSONExtractArrayRaw(payload_json,'user_agents')),
   arrayMap(s -> if(JSONExtractString(s,'family')='user_agent', JSONExtractString(s,'value'), ''), JSONExtractArrayRaw(payload_json,'feature_samples'))
  ), [])
 )))
))) AS model_entry
WHERE subject_ip!='';
