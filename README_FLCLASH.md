# FlClash 节点聚合

这个仓库在保留原有 VPN Gate 更新的同时，增加一套公开 FlClash 聚合配置。

## 导入地址

动态聚合配置

`https://raw.githubusercontent.com/jjh126uxx-dot/vpngate-jp-kr-home/main/flclash-aggregate.yaml`

扁平快照

`https://raw.githubusercontent.com/jjh126uxx-dot/vpngate-jp-kr-home/main/output/flclash-aggregate.yaml`

动态配置适合 FlClash 和 Mihomo。每个公开源都保留为独立 `proxy-provider`，更新周期为 24 小时。FlClash 本机已经存在相同 URL 的原始订阅时，会把这些 provider 绑定到原始订阅的本地缓存，原始订阅的自动更新机制继续生效。

扁平快照适合只支持单文件节点列表的客户端，由 GitHub Actions 每 6 小时重新抓取。构建会保留最近一次成功抓取的源缓存，单个源临时失效时不会清空整份快照。

## 分组

- `🧭 节点总控` 是规则出口，`MATCH` 已指向这里
- `🚀 自动选择` 汇总所有 provider 并按延迟测速
- `🌍 全部节点` 可以手动选择自动组或具体节点
- 国家组按国家关键词、旗帜和国家代码分类
- `🌐 其他地区` 收纳没有识别到国家的节点

## 更新流程

- 原始 FlClash URL 订阅由 FlClash 自己按 24 小时周期更新
- 公开动态配置由 GitHub Actions 每 6 小时刷新文件和源状态
- `output/flclash-aggregate-status.json` 记录每个源的抓取方式、节点数和失败原因
- 失败保护要求最终快照至少有 200 个节点，低于阈值时不替换旧输出

## 本次交接范围

公开仓库只保存公开订阅源和聚合脚本。你本机的自用机场订阅没有写入仓库，已保留在 FlClash 本地聚合配置中。
