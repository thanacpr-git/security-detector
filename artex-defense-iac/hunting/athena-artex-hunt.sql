-- Replace cloudtrail_logs with your table and add partition filters.

-- 1) Resources created with an ARTEX name
SELECT eventtime, awsregion, eventsource, eventname, useridentity.arn AS principal,
       sourceipaddress, useragent, requestparameters
FROM cloudtrail_logs
WHERE eventtime >= '2026-08-01T00:00:00Z' AND readonly = 'false'
  AND regexp_like(lower(requestparameters), '":"/?art(e)?x')
ORDER BY eventtime;

-- 2) ARTEX role session names
SELECT eventtime, awsregion, eventsource, eventname, useridentity.arn AS principal, sourceipaddress, useragent
FROM cloudtrail_logs
WHERE eventtime >= '2026-08-01T00:00:00Z'
  AND ( regexp_like(lower(useridentity.arn), ':assumed-role/[^/]+/art(e)?x')
     OR (eventname = 'AssumeRole' AND regexp_like(lower(requestparameters), '"rolesessionname":"art(e)?x')) )
ORDER BY eventtime;

-- 3) ARTEX user agents
SELECT eventtime, awsregion, eventsource, eventname, useridentity.arn AS principal, sourceipaddress, useragent
FROM cloudtrail_logs
WHERE eventtime >= '2026-08-01T00:00:00Z'
  AND regexp_like(lower(useragent), '(^|[ /(])art(e)?x')
ORDER BY eventtime;

-- 4) Discovery burst: one principal, many AccessDenied in 10 minutes
SELECT useridentity.arn AS principal, sourceipaddress,
       date_trunc('minute', from_iso8601_timestamp(eventtime)) AS minute,
       count(*) AS denied, count(DISTINCT eventsource) AS services
FROM cloudtrail_logs
WHERE eventtime >= '2026-08-01T00:00:00Z' AND errorcode IN ('AccessDenied','Client.UnauthorizedOperation')
GROUP BY 1,2,3 HAVING count(*) > 50
ORDER BY denied DESC;

-- 5) Secret harvesting: many distinct secrets read by one principal
SELECT useridentity.arn AS principal, sourceipaddress, count(DISTINCT json_extract_scalar(requestparameters,'$.secretId')) AS secrets
FROM cloudtrail_logs
WHERE eventtime >= '2026-08-01T00:00:00Z' AND eventname = 'GetSecretValue'
GROUP BY 1,2 HAVING count(DISTINCT json_extract_scalar(requestparameters,'$.secretId')) > 10
ORDER BY secrets DESC;
