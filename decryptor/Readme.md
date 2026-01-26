### Go 解密器（高性能）

目录：`decryptor/`

构建：

- `go build`

用法（单文件）：

- `decryptor -i <input.encrypted> -p <password>`
- `decryptor -i <input.encrypted> -o <output> -p <password>`
- `decryptor -i <input.encrypted> -p <password> -d`

用法（目录递归）：

- `decryptor -i <input_dir> -p <password> -r`
- `decryptor -i <input_dir> -o <output_dir> -p <password> -r`
- `decryptor -i <input_dir> -p <password> -r -d`

说明：

- `-o` 可选，省略时默认输出到源目录
- 目录模式仅处理 `.encrypted` 文件，并保持相对路径结构
- `-d` 会在解密成功后删除源文件
