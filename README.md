# jp-home-autofresh

日本家宽节点自动保鲜仓库。GitHub Actions 每 6 小时跑一次 `refresh.py`：
从 VPN Gate 官方清单的公开镜像拉最新节点，筛日本、TCP、非官方中继
（排除 public-vpn-*）、非机房（ip-api hosting 标记排除），生成
`jp-home.yaml`（Mihomo proxy-provider 格式，20 个节点）并自动提交。

节点是 VPN Gate 公开志愿者节点，文件里没有任何个人密钥或订阅信息，
仓库可以公开。iKuuu 订阅链接只填在本地 FlClash 配置里，不进这个仓库。

FlClash 侧引用（jsDelivr，国内可达性比 raw.githubusercontent 好）：

```
https://cdn.jsdelivr.net/gh/<GitHub用户名>/<仓库名>@main/jp-home.yaml
```

手动刷新：仓库页 Actions -> Refresh JP home nodes -> Run workflow。
