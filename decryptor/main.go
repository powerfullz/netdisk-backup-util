package main

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/pbkdf2"
)

const (
	encryptedMagic   = "NDBKUP01"
	encryptedVersion = 1

	saltLen       = 16
	nonceLen      = 8
	chunkSizeLen  = 4
	originSizeLen = 8

	pbkdf2Iterations = 200_000
	aes128KeyLen     = 16

	encryptedExt = ".encrypted"

	filenameEncryptPrefix = "NDB64_"
	filenameSalt          = "ND_FILENAME_SALT"
)

type encryptionMeta struct {
	Salt         []byte
	Nonce        []byte
	ChunkSize    uint32
	OriginalSize uint64
}

func deriveAES128Key(password string, salt []byte) []byte {
	return pbkdf2.Key([]byte(password), salt, pbkdf2Iterations, aes128KeyLen, sha256.New)
}

func readEncryptionHeader(r io.Reader) (*encryptionMeta, error) {
	magic := make([]byte, len(encryptedMagic))
	if _, err := io.ReadFull(r, magic); err != nil {
		return nil, fmt.Errorf("读取 magic 失败: %w", err)
	}
	if string(magic) != encryptedMagic {
		return nil, errors.New("加密文件格式不正确（magic 不匹配）")
	}
	version := make([]byte, 1)
	if _, err := io.ReadFull(r, version); err != nil {
		return nil, fmt.Errorf("读取 version 失败: %w", err)
	}
	if int(version[0]) != encryptedVersion {
		return nil, errors.New("加密文件版本不受支持")
	}

	salt := make([]byte, saltLen)
	nonce := make([]byte, nonceLen)
	chunkSizeBytes := make([]byte, chunkSizeLen)
	originalSizeBytes := make([]byte, originSizeLen)

	if _, err := io.ReadFull(r, salt); err != nil {
		return nil, fmt.Errorf("读取 salt 失败: %w", err)
	}
	if _, err := io.ReadFull(r, nonce); err != nil {
		return nil, fmt.Errorf("读取 nonce 失败: %w", err)
	}
	if _, err := io.ReadFull(r, chunkSizeBytes); err != nil {
		return nil, fmt.Errorf("读取 chunk_size 失败: %w", err)
	}
	if _, err := io.ReadFull(r, originalSizeBytes); err != nil {
		return nil, fmt.Errorf("读取 original_size 失败: %w", err)
	}

	chunkSize := binary.LittleEndian.Uint32(chunkSizeBytes)
	originalSize := binary.LittleEndian.Uint64(originalSizeBytes)

	if chunkSize == 0 {
		return nil, errors.New("chunk_size 必须大于 0")
	}

	return &encryptionMeta{
		Salt:         salt,
		Nonce:        nonce,
		ChunkSize:    chunkSize,
		OriginalSize: originalSize,
	}, nil
}

func decryptFile(inputPath string, outputPath string, password string) error {
	in, err := os.Open(inputPath)
	if err != nil {
		return fmt.Errorf("打开输入文件失败: %w", err)
	}
	defer in.Close()

	meta, err := readEncryptionHeader(in)
	if err != nil {
		return err
	}

	key := deriveAES128Key(password, meta.Salt)
	block, err := aes.NewCipher(key)
	if err != nil {
		return fmt.Errorf("初始化 AES 失败: %w", err)
	}
	iv := make([]byte, aes.BlockSize)
	copy(iv, meta.Nonce)
	stream := cipher.NewCTR(block, iv)

	out, err := os.Create(outputPath)
	if err != nil {
		return fmt.Errorf("创建输出文件失败: %w", err)
	}
	defer out.Close()

	reader := bufio.NewReaderSize(in, int(meta.ChunkSize))
	writer := bufio.NewWriterSize(out, int(meta.ChunkSize))
	defer writer.Flush()

	buf := make([]byte, meta.ChunkSize)
	for {
		n, readErr := reader.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			stream.XORKeyStream(chunk, chunk)
			if _, err := writer.Write(chunk); err != nil {
				return fmt.Errorf("写入输出失败: %w", err)
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return fmt.Errorf("读取输入失败: %w", readErr)
		}
	}

	if meta.OriginalSize > 0 {
		if err := writer.Flush(); err != nil {
			return fmt.Errorf("刷新输出失败: %w", err)
		}
		if err := out.Truncate(int64(meta.OriginalSize)); err != nil {
			return fmt.Errorf("截断输出失败: %w", err)
		}
	}

	return nil
}

func decryptName(encryptedName string, password string) string {
	if !strings.HasPrefix(encryptedName, filenameEncryptPrefix) {
		return encryptedName
	}
	encoded := encryptedName[len(filenameEncryptPrefix):]
	// Python uses urlsafe_b64encode but rstrip("="). Go's RawURLEncoding handles this.
	data, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return encryptedName
	}

	key := deriveAES128Key(password, []byte(filenameSalt))
	block, err := aes.NewCipher(key)
	if err != nil {
		return encryptedName
	}
	// Python: cipher = AES.new(key, AES.MODE_CTR, nonce=b"\x00" * 8)
	// CTR mode counter is 16 bytes. Nonce (8 bytes) + Initial Counter (8 bytes).
	iv := make([]byte, aes.BlockSize)
	stream := cipher.NewCTR(block, iv)
	decrypted := make([]byte, len(data))
	stream.XORKeyStream(decrypted, data)
	return string(decrypted)
}

func decryptPath(relPath string, password string) string {
	parts := strings.Split(filepath.ToSlash(relPath), "/")
	for i, part := range parts {
		if part == "" {
			continue
		}
		parts[i] = decryptName(part, password)
	}
	return filepath.FromSlash(strings.Join(parts, "/"))
}

func outputPathForInput(inputPath string, outputBase string, inputRoot string, password string) (string, error) {
	rel, err := filepath.Rel(inputRoot, inputPath)
	if err != nil {
		return "", fmt.Errorf("计算相对路径失败: %w", err)
	}

	// 先解密路径组件
	rel = decryptPath(rel, password)

	if strings.HasSuffix(strings.ToLower(rel), encryptedExt) {
		rel = rel[:len(rel)-len(encryptedExt)]
	} else {
		rel = rel + ".decrypted"
	}
	return filepath.Join(outputBase, rel), nil
}

func ensureParentDir(path string) error {
	dir := filepath.Dir(path)
	if dir == "." || dir == "" {
		return nil
	}
	return os.MkdirAll(dir, 0o755)
}

func decryptSingle(inputPath string, outputPath string, password string, deleteAfter bool) error {
	if err := ensureParentDir(outputPath); err != nil {
		return fmt.Errorf("创建输出目录失败: %w", err)
	}
	if err := decryptFile(inputPath, outputPath, password); err != nil {
		return err
	}
	if deleteAfter {
		if err := os.Remove(inputPath); err != nil {
			return fmt.Errorf("删除源文件失败: %w", err)
		}
	}
	return nil
}

func main() {
	inputPath := flag.String("i", "", "输入 .encrypted 文件路径")
	outputPath := flag.String("o", "", "输出文件/目录路径（可选，默认源目录）")
	password := flag.String("p", "", "解密口令")
	recursive := flag.Bool("r", false, "输入为目录时递归解密")
	deleteAfter := flag.Bool("d", false, "解密成功后删除源文件")
	flag.Parse()

	if *inputPath == "" || *password == "" {
		fmt.Fprintln(os.Stderr, "用法: decryptor -i <input> [-o <output>] -p <password> [-r] [-d]")
		os.Exit(2)
	}

	info, err := os.Stat(*inputPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "读取输入失败:", err)
		os.Exit(1)
	}

	if info.IsDir() {
		if *outputPath == "" {
			*outputPath = *inputPath
		}
		if !*recursive {
			fmt.Fprintln(os.Stderr, "输入为目录时需要指定 -r")
			os.Exit(2)
		}
		outInfo, err := os.Stat(*outputPath)
		if err != nil {
			if os.IsNotExist(err) {
				if err := os.MkdirAll(*outputPath, 0o755); err != nil {
					fmt.Fprintln(os.Stderr, "创建输出目录失败:", err)
					os.Exit(1)
				}
			} else {
				fmt.Fprintln(os.Stderr, "读取输出路径失败:", err)
				os.Exit(1)
			}
		} else if !outInfo.IsDir() {
			fmt.Fprintln(os.Stderr, "输入为目录时输出路径必须为目录")
			os.Exit(2)
		}

		total := 0
		failed := 0
		walkErr := filepath.WalkDir(*inputPath, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				return nil
			}
			if !strings.HasSuffix(strings.ToLower(d.Name()), encryptedExt) {
				return nil
			}
			outPath, err := outputPathForInput(path, *outputPath, *inputPath, *password)
			if err != nil {
				failed++
				fmt.Fprintln(os.Stderr, "跳过文件:", err)
				return nil
			}
			total++
			if err := decryptSingle(path, outPath, *password, *deleteAfter); err != nil {
				failed++
				fmt.Fprintln(os.Stderr, "解密失败:", path, err)
			}
			return nil
		})
		if walkErr != nil {
			fmt.Fprintln(os.Stderr, "遍历目录失败:", walkErr)
			os.Exit(1)
		}
		if total == 0 {
			fmt.Println("未找到可解密文件")
			return
		}
		if failed > 0 {
			fmt.Printf("解密完成：成功 %d，失败 %d\n", total-failed, failed)
			os.Exit(1)
		}
		fmt.Printf("解密完成：成功 %d\n", total)
		return
	}

	outputBase := *outputPath
	if outputBase == "" {
		outputBase = filepath.Dir(*inputPath)
	}
	fileOut := outputBase
	if outInfo, err := os.Stat(outputBase); err == nil && outInfo.IsDir() {
		outPath, err := outputPathForInput(*inputPath, outputBase, filepath.Dir(*inputPath), *password)
		if err != nil {
			fmt.Fprintln(os.Stderr, "计算输出路径失败:", err)
			os.Exit(1)
		}
		fileOut = outPath
	}

	if err := decryptSingle(*inputPath, fileOut, *password, *deleteAfter); err != nil {
		fmt.Fprintln(os.Stderr, "解密失败:", err)
		os.Exit(1)
	}

	fmt.Println("解密完成")
}
