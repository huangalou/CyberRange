# wazuh-logtest fixture — nginx 路徑枚舉(頻率規則)

Catalog: `catalog/nginx/access/1.x/access-native.yaml`(`path_mode=sweep`)
Decoder(Phase 2 `name`): `web-accesslog`(內建)
規則: `deploy/wazuh-rule-patch/local_web_path_enum.xml`(100045,SIEM 端,需先套用)

與其他 fixture 組不同,這組的每個樣本是**多行**:整個檔案走同一個 logtest
session,頻率規則才累計得起來。`phase3_*` 看 session 裡最後一次命中的規則(通常就是最後一行),`session_must_fire` /
`session_must_not_fire` 看整段。

> logtest 以送進來的當下計時,整個檔案在一秒內跑完,所以這組驗的是「計數條件」,
> 不是「時間窗」。時間窗要靠實彈(`runbooks/web-path-enumeration-detect.md`)。

## 跑這一組(repo root)

```bash
WAZUH_SSH=lab@192.0.2.10 WAZUH_CONTAINER=<wazuh-manager-container> \
  python scripts/wazuh_logtest_fixtures.py nginx-path-enumeration
# manager 容器在本機(沙盒)
WAZUH_SSH=local WAZUH_CONTAINER=wazuh-sandbox \
  python scripts/wazuh_logtest_fixtures.py nginx-path-enumeration
```

## 通過條件(對 expected.json)

| Fixture | 內容 | 100045 | 說明 |
|---|---|---|---|
| sweep-21-distinct | 同來源 21 個相異路徑,404 | 最後一行 fire(level ≥ 11) | 門檻是 20,但第 14 筆被內建 31151 收走,所以要 21 筆 |
| sweep-20-distinct | 同來源 20 個相異路徑,404 | 不得出現 | 邊界的另一側 |
| same-path-40 | 同來源同一路徑 40 次,404 | 不得出現 | 31151 照常 fire |
| three-paths-cycling-60 | 同來源 3 個路徑循環 60 次,404 | **會 fire** | `different_url` 比的是「與目前這筆不同」,不是相異值計數 |
| sweep-40-status-200 | 同來源 40 個相異路徑,200 | 不得出現 | 2xx 不在 31101 底下 |
| sweep-40-from-40-sources | 40 個來源各 1 筆,404 | 不得出現 | `same_source_ip` |

把規則的 level 改成 10 再跑,`sweep-21-distinct` 與 `three-paths-cycling-60` 會失敗:
31151 先把事件用掉,100045 湊不到門檻。這是這組 fixture 要守住的回歸。

## 重新產生樣本

樣本由 catalog 以 `path_mode=sweep` 產生,時間戳與其他欄位釘住,所以每次產生的
內容相同:

```bash
cyberrange gen --vendor nginx --product access --version 1.x --log-type access.combined \
  --count 21 --param path_mode=sweep --param client_pool=203.0.113.5 --param status=404 \
  --param method=GET --param protocol=HTTP/1.1 --param remote_user=- \
  --param ts=03/Dec/2026:08:00:00 --param body_bytes_sent=153 --param referer=- \
  --param user_agent=cyberrange-fixture/1.0 > sample-sweep-21-distinct.log
```
