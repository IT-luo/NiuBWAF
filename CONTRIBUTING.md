# 参与 NiuB WAF

欢迎试用、反馈部署体验、完善文档、补测试和提交代码。第一次参与，可以从 [新手任务](https://github.com/IT-luo/NiuBWAF/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) 开始。认领前在 Issue 留言，说明准备做哪部分和怎么验证，方便大家协调。

## 提交问题

在 [GitHub Issues](https://github.com/IT-luo/NiuBWAF/issues) 搜索已有记录。报告故障时请提供 NiuB WAF 版本、操作系统、部署方式、复现步骤、预期与实际结果。请先隐去账号、域名、Cookie、令牌、私钥及用户数据。安全问题请看 [安全报告说明](SECURITY.md)。

## 本地开发

用 Fork 建自己的分支。Go 版本以 [go.mod](go.mod) 为准，前端测试使用 Node.js 22。控制台资源由 Go 二进制内嵌，修改 HTML、CSS 或 JS 后重启开发实例即可验证。

```bash
git clone https://github.com/你的用户名/NiuBWAF.git
cd NiuBWAF
go run . -data ./.local-data -proxy 127.0.0.1:8080 -tls 127.0.0.1:8443 -admin 127.0.0.1:9443
```

打开 https://127.0.0.1:9443 。开发实例使用本机证书，首次初始化的管理员密码在启动日志中显示，登录后按页面提示修改。请勿提交本地数据目录、数据库或凭据。需要测试反向代理时，可另开终端运行 `node test/upstream.js`，并在本地管理台添加指向测试源站的站点。

## 提交 PR

1. 一个 PR 聚焦一个问题。较大的功能、配置兼容性变更或数据迁移，先在 Issue 里明确方案和验收条件。
2. 修改 Go 文件后运行 `gofmt`。提交前运行以下命令：

   ```bash
   go vet ./...
   go test -count=1 ./...
   node --test test/*.test.cjs
   ```

3. PR 说明改动、影响范围和实际验证结果，关联对应 Issue。界面改动请附截图，响应式改动同时提供桌面和窄屏。
4. 通过检查和维护者审阅后合并。贡献代码遵循项目的 [Apache 2.0 许可证](LICENSE)。
