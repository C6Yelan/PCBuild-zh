[English](README.md) | 繁體中文

# PCBuild-zh

**已封存：早期原型，不再積極開發。** 最後版本為 [`v1.0.0`](https://github.com/C6Yelan/PCBuild-zh/releases/tag/v1.0.0)。本 repository 保留作為技術探索紀錄。

PCBuild-zh 是早期的個人專案，嘗試將 AI 與電腦零件選購、組裝建議結合，使用台灣零售零件資料並以繁體中文回答。專案未完全達成原先預期的產品目標，主要開發已經停止。

## 探索的內容

這個原型嘗試把需求理解、零件檢索、相容性規則與 LLM 回答串成可追溯的流程，而不是讓語言模型直接產生配單。

- **檢索**：以 PostgreSQL 全文檢索查詢零件目錄，可選用 Typesense。這是關鍵字式檢索；專案沒有使用 embedding 或向量資料庫。
- **相容性規則**：依規則過濾候選，例如 CPU 與主機板 socket、記憶體世代、機殼支援的板型，以及估算的 PSU 瓦數。規則並不完整。
- **LLM 回答**：請求送到 OpenAI 相容的 provider（另含 Google GenAI client），回應經過文字檢查後才回傳。
- **資料管線**：原價屋（CoolPC）公開頁面的 crawler，接著是解析、驗證、staging 與 catalog 合併。
- **應用與維運**：含帳號處理的 FastAPI 後端、靜態網頁前端、Docker Compose 部署，以及 Loki／Grafana 觀測設定。

## 狀態與限制

- 推薦品質與預算分配未經完整評估。
- 相容性規則不完整，不能取代人工檢查。
- 零件資料可能已過期。
- 部分流程仍停留在原型階段。
- 不適合作為實際購買決策或正式環境的依據。

## 與 PartsRadarTW 的關係

PCBuild-zh 與 [PartsRadarTW](https://github.com/C6Yelan/PartsRadarTW) 處理同一個問題領域：台灣電腦零組件資料。這個原型之後，工作轉向獨立的資料平台方向，也就是價格搜尋與追蹤，並在以 TypeScript 撰寫的新 repository 中進行。PartsRadarTW 是全新的程式碼，並非以本專案為基礎。

## 文件

- [文件索引](docs/README.md)
- [專案架構](docs/project-architecture.md)
- [Smoke Test](docs/SMOKE_TEST.md)
- [Release 紀錄](https://github.com/C6Yelan/PCBuild-zh/releases)

主要目錄：`web/`（靜態前端）、`backend/api/` 與 `backend/core/`（FastAPI）、`backend/services/chat/`（檢索、context pack、規則檢查）、`backend/services/crawler/` 與 `backend/services/catalog/`（資料蒐集與查詢）、`backend/tools/` 與 `observability/`（維運）。

## 授權

[MIT](LICENSE)
