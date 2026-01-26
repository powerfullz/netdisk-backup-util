# 测试说明

本目录用于放置测试用例与手动测试流程说明。

## 手动测试流程（失败记录与重试）

1. 准备环境
   - 确保 `.env` 中已配置：
     - `BAIDU_APP_KEY`
     - `BAIDU_SECRET_KEY`
     - `BAIDU_APP_NAME`
     - （如需加密测试）`FILE_ENCRYPTION_PASSWORD`
   - 确保存在可上传的本地文件（示例：`demo/uploadtestdata/a.txt`）。

2. 制造一次失败上传并记录
   - 断网后执行上传，或使用非法远端路径触发失败。
   - 检查 `data/failed_uploads.json` 是否创建并写入失败条目。

3. 修复失败原因并重试
   - 恢复网络或改回合法路径。
   - 运行 `retry-failed`。
   - 成功条目应从 `failed_uploads.json` 删除。

4. 验证失败条目仍保留
   - 再次制造失败后执行 `retry-failed`。
   - 失败条目仍应保留，`attempts` 递增，`last_error` 更新。

5. （可选）加密失败重试验证
   - 使用 `--encrypt` 上传失败。
   - 暂时移除 `FILE_ENCRYPTION_PASSWORD` 后运行 `retry-failed`。
   - 应提示缺少密码，失败条目保留。

6. 清理
   - 视情况删除 `data/failed_uploads.json` 与远端测试文件。
