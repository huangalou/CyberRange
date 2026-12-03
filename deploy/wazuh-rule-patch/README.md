# Wazuh rule patch — Web 路徑枚舉(`local_web_path_enum.xml`)

SIEM 端的規則,不屬於 CyberRange 本體。放在這裡是因為 `nginx/access/1.x` 的
`path_mode=enumerate` / `sweep` 需要一條對應的偵測才驗得到東西,而 Wazuh 內建
ruleset 的 web 規則沒有以「不同 URL」計數的。

| 項目 | 值 |
|---|---|
| 規則 | `100045`(範例 id,請換成自己 local 區段的空號) |
| 條件 | 同來源、60 秒內、20 筆以上 url 不同且回 4xx(掛內建 31101) |
| level | 11(必須高於內建 31151 的 10,原因見規則檔開頭註解) |
| 驗證版本 | Wazuh 4.14.10 |
| fixture | `tests/fixtures/wazuh-logtest/nginx-path-enumeration/` |
| runbook | `runbooks/web-path-enumeration-detect.md` |

## 套用前先在沙盒驗

不需要動到正式的 manager。起一個拋棄式容器,放進規則,跑 fixture:

```bash
docker run -d --name wazuh-sandbox wazuh/wazuh-manager:4.14.10
# 等 analysisd 起來
docker exec wazuh-sandbox /var/ossec/bin/wazuh-control status | grep analysisd

docker cp deploy/wazuh-rule-patch/local_web_path_enum.xml \
  wazuh-sandbox:/var/ossec/etc/rules/local_web_path_enum.xml
docker exec wazuh-sandbox chown wazuh:wazuh /var/ossec/etc/rules/local_web_path_enum.xml
docker exec wazuh-sandbox /var/ossec/bin/wazuh-analysisd -t        # 必須 exit 0

WAZUH_SSH=local WAZUH_CONTAINER=wazuh-sandbox \
  python scripts/wazuh_logtest_fixtures.py nginx-path-enumeration   # 預期 6 passed

docker rm -f wazuh-sandbox
```

自己環境若在 31101 底下有其他自訂規則(敏感路徑探測之類),把那些規則檔也放進
沙盒再跑一次:它們會分走事件,影響本規則實際需要的筆數。

## 套用到正式 manager

1. 把 rule id 換成自己環境的空號:`grep -rho 'rule id="1000[0-9]*"' /var/ossec/etc/rules | sort -u`
2. 確認 `<group>` 名稱不是任何既有 `if_matched_group` / `if_group` 值的 superstring
   (Wazuh 對 group 做子字串比對):`grep -rhoE '<if_(matched_)?group>[^<]+' /var/ossec/etc/rules /var/ossec/ruleset/rules | sort -u`
3. 放進 `/var/ossec/etc/rules/`,owner `wazuh:wazuh`。
4. `wazuh-analysisd -t` 必須沒有 ERROR。**這一步失敗就不要 restart**,否則 analysisd
   起不來,偵測會中斷。
5. `wazuh-control restart`(在 manager 容器內跑;不要用 `docker compose restart`)。
6. 跑 fixture 確認:`python scripts/wazuh_logtest_fixtures.py nginx-path-enumeration`。
7. 照 runbook 做一次實彈(頻率規則以事件到達時間計,logtest 通過不代表實彈會 fire)。

## Rollback

刪掉 `/var/ossec/etc/rules/local_web_path_enum.xml`,`wazuh-analysisd -t`,
`wazuh-control restart`。沒有 decoder、list 或其他檔案的相依。

## 套用前要評估的事

- **誤報面**:任何來源在 60 秒內對 20 個以上不同路徑拿到 4xx 都會 fire,包含壞掉的
  前端 build(一次載入大量不存在的靜態檔)與正當的弱點掃描。level 11 在多數環境
  不會觸發通知或 active response,請對照自己的門檻。
- **不是相異值計數**:只在 3 個路徑之間循環的來源,約 31 筆後也會 fire。
- **會漏的**:回 2xx / 3xx 的枚舉(SPA 對任何路徑都回 200 的站台)、被 31101 其他
  子規則收走的請求。
