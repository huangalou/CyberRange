# Web Path Enumeration Runbook — 相異路徑計數類偵測的端到端驗證

> 用 nginx access log 的 `path_mode=sweep` / `enumerate` 驗證「單一來源短時間內請求大量不同路徑」
> 的 Wazuh 規則。重點不只是「會不會 fire」,而是**它實際在數什麼**。

## Purpose

掃描器、目錄爆破工具與自主代理的共同特徵是:同一個來源、短時間、大量**不同**的路徑、多數回 4xx。
內建 ruleset 只有「同來源多筆 4xx」(31151,數的是事件數),沒有以路徑相異程度計數的 web 規則。

本 runbook 驗證 SIEM 端新增的一條規則(`deploy/wazuh-rule-patch/local_web_path_enum.xml`,範例 id
100045),並把驗證過程中量到的三個行為記下來 —— 這三個行為從規則的 XML 上看不出來。

---

## 偵測現實(誠實說明,runbook 不 overclaim)

Wazuh 4.14.10,沙盒(`wazuh-logtest`)與 lab manager 實彈的結果:

| 行為 | 結果 | 說明 |
|---|---|---|
| 規則 level 與內建 31151 相同(10) | ❌ 永遠不 fire | 頻率規則 fire 後,它用到的事件不再給同 level 或更低 level 的頻率規則計數。31151 每 14 筆 fire 一次,新規則湊不到 20。40 個相異路徑也不 fire |
| 規則 level 11 | ✅ fire | 第 21 筆(不是第 20 筆:第 14 筆最後命中的是 31151,不算在 31101 的計數裡) |
| `<different_url />` | ⚠️ 不是相異值計數 | 語意是「先前事件的 url 與**目前這筆**不同」。只在 3 個路徑之間循環的來源,約第 31 筆也會 fire |
| 回 2xx 的枚舉 | ❌ 不 fire | 規則掛在 31101(4xx)底下。對任何路徑都回 200 的 SPA 站台,這條規則是盲的 |
| 被 31101 其他子規則收走的請求 | ❌ 不計入 | 例如 `.bak` / `.sql` / `.zip`(內建 31516)或站台自訂的敏感路徑規則 |

**結論**:這條規則是「路徑枚舉」的近似。Wazuh 的頻率規則表達不了真正的 distinct count;需要精確的
相異值計數時,要在有聚合能力的地方做(例如對 indexer 做 `cardinality` 聚合的排程查詢)。

---

## 環境

| 服務 | Host | 端點 |
|---|---|---|
| Wazuh Manager(syslog ingest) | `192.0.2.10` | UDP 514 |
| Manager 容器 | `192.0.2.10` | `<wazuh-manager-container>` |

SSH:`ssh lab@192.0.2.10`。文件中的位址皆為 RFC 5737 示例位址,請換成自己的。

測試來源位址用 `203.0.113.5`(TEST-NET-3)。**送之前確認你的 SIEM 沒有會對來源位址自動封鎖的
active response 綁在會被打到的規則上**;預設清單的 `/.git/` 目錄與 `.bak` 類副檔名最容易踩到這類規則。
`sweep` 的前 220 筆刻意避開這兩者。

---

## Prerequisites

1. 規則已套用(`deploy/wazuh-rule-patch/README.md`),`wazuh-analysisd -t` 無 ERROR,manager 已 restart。
2. `cyberrange` CLI 可用,sink host 可達。
3. nginx access log 經 UDP syslog 進 manager 時能被 `web-accesslog` decoder 解開(步驟 1 會確認)。

---

## 步驟 1 — fixture(計數條件)

```bash
WAZUH_SSH=lab@192.0.2.10 WAZUH_CONTAINER=<wazuh-manager-container> \
  python scripts/wazuh_logtest_fixtures.py nginx-path-enumeration
```

預期 `6 passed, 0 failed`。各 fixture 的意義見
`tests/fixtures/wazuh-logtest/nginx-path-enumeration/README.md`。

logtest 把整個樣本在一秒內跑完,所以這一步只驗計數條件,不驗時間窗。

## 步驟 2 — 實彈(時間窗)

頻率規則以事件**到達時間**計,所以要真的照節奏送。每一輪用不同的 User-Agent 標記,方便反查;
輪與輪之間至少隔 90 秒,讓前一輪的事件離開 31151 與 100045 的時間窗。

```bash
SINK=udp://192.0.2.10:514
gen() {  # gen <標記> <burst> [其他 --param ...]
  mark=$1; burst=$2; shift 2
  cyberrange gen --vendor nginx --product access --version 1.x --log-type access.combined \
    --burst "$burst" --param client_pool=203.0.113.5 --param status=404 \
    --param "user_agent=$mark" "$@" --sink "$SINK"
}

gen pe-a-21-in-40s   21/40s  --param path_mode=sweep                      # 預期 100045 ×1
gen pe-b-20-in-40s   20/40s  --param path_mode=sweep                      # 預期 100045 ×0(邊界)
gen pe-c-21-in-150s  21/150s --param path_mode=sweep                      # 預期 100045 ×0(超出 60 秒)
gen pe-d-same-40     40/40s  --param path=/admin/login.php                # 預期 100045 ×0,31151 照常
gen pe-e-3-cycle-60  60/40s  --param path_mode=sweep --param 'enum_dirs=["/"]' \
                             --param 'enum_names=["a","b","c"]' --param 'enum_exts=[""]'   # 預期 100045 ≥1
```

> 本機 shell 是 zsh 時,把上面存成 bash 腳本再跑。

## 步驟 3 — 反查

`alerts.json` 要用 JSON parse 看 `rule.id`,不要用 grep 數字串(active response 之類的告警會在
`full_log` 內嵌別條規則的 JSON,grep 會多算)。

```bash
ssh lab@192.0.2.10 "docker exec -i <wazuh-manager-container> python3 - pe-a-21-in-40s" <<'EOF'
import collections, json, sys
mark, by_rule = sys.argv[1], collections.Counter()
with open("/var/ossec/logs/alerts/alerts.json", errors="replace") as f:
    for line in f:
        if mark in line:
            try:
                by_rule[json.loads(line)["rule"]["id"]] += 1
            except ValueError:
                pass
print(mark, dict(sorted(by_rule.items())))
EOF
```

---

## 預期與實測

lab manager(Wazuh 4.14.10),UDP syslog,2026-12-03。每輪送出的筆數與產生的告警數相同(無掉包)。
實測時每輪用不同的來源位址(`203.0.113.11`–`.15`),輪與輪的計數互不干擾,所以不需要間隔 90 秒。

| 輪 | 內容 | 預期 100045 | 31101 | 31151 | 100045 |
|---|---|---|---|---|---|
| a | 21 個相異路徑 / 40 秒 | 1 | 19 | 1 | **1** ✅ |
| b | 20 個相異路徑 / 40 秒 | 0 | 19 | 1 | 0 ✅ |
| c | 21 個相異路徑 / 150 秒 | 0 | 21 | 0 | 0 ✅ |
| d | 同一路徑 40 次 / 40 秒 | 0 | 38 | 2 | 0 ✅ |
| e | 3 個路徑循環 60 次 / 40 秒 | ≥ 1 | 55 | 3 | **2** ⚠️ |

- a / b:邊界在第 21 筆,與 fixture 一致。
- c:同樣 21 個相異路徑,拉長到 150 秒就不 fire,時間窗有效。間隔約 7 秒,31151 的 14 筆 / 90 秒也湊不到。
- e:只有 3 個相異路徑卻 fire 兩次。這是 `different_url` 的語意,不是規則寫錯;要當成這類規則的已知誤報面。

這是單次 lab 量測,不是效能或偵測率的保證。

---

## 排查

| 症狀 | 可能原因 |
|---|---|
| fixture 的 `sweep-21-distinct` 失敗,最後一行是 31101 | 規則 level 沒有高於 31151;或 31101 底下有其他自訂子規則把樣本的路徑收走 |
| fixture 過、實彈 a 輪不 fire | 事件沒有在 60 秒內到齊(UDP 掉包、relay 延遲);先看 31101 的筆數是不是 20 左右 |
| a 輪 31101 明顯少於 20 | 路徑被其他規則收走。用 `--count 30 --param path_mode=sweep` 產生樣本丟 logtest,看每一筆落在哪條 |
| 實彈後來源被封鎖 | 流量打到綁了 active response 的規則;檢查 `enum_dirs` / `enum_exts` 與自己環境的規則 |
