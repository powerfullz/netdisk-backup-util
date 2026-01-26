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
	"sync/atomic"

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

// Decryptor holds configuration and state for the decryption process
type Decryptor struct {
	Password    string
	Recursive   bool
	DeleteAfter bool
	FilenameKey []byte

	// Stats
	SuccessCount int64
	FailCount    int64
}

func NewDecryptor(password string, recursive, deleteAfter bool) *Decryptor {
	// Optimization: Derive filename key once
	key := deriveAES128Key(password, []byte(filenameSalt))
	return &Decryptor{
		Password:    password,
		Recursive:   recursive,
		DeleteAfter: deleteAfter,
		FilenameKey: key,
	}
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

func (d *Decryptor) decryptFile(inputPath string, outputPath string) error {
	in, err := os.Open(inputPath)
	if err != nil {
		return fmt.Errorf("打开输入文件失败: %w", err)
	}
	defer in.Close()

	meta, err := readEncryptionHeader(in)
	if err != nil {
		return err
	}

	// For content, we must derive key per file using the unique salt
	key := deriveAES128Key(d.Password, meta.Salt)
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

// decryptName uses the pre-calculated FilenameKey
func (d *Decryptor) decryptName(encryptedName string) string {
	encryptedName = strings.TrimSuffix(encryptedName, encryptedExt)
	if !strings.HasPrefix(encryptedName, filenameEncryptPrefix) {
		return encryptedName
	}
	encoded := encryptedName[len(filenameEncryptPrefix):]
	data, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return encryptedName
	}

	// Use cached key
	block, err := aes.NewCipher(d.FilenameKey)
	if err != nil {
		return encryptedName
	}
	// Python: cipher = AES.new(key, AES.MODE_CTR, nonce=b"\x00" * 8)
	// CTR mode counter is 16 bytes. Nonce (8 bytes) + Initial Counter (8 bytes).
	// When using NewCTR with 16-byte block size and default IV/nonce usage in the original compatible code:
	// Go's cipher.NewCTR(block, iv) expects iv to be BlockSize (16 bytes).
	// The original code used make([]byte, aes.BlockSize) which is all zeros.
	iv := make([]byte, aes.BlockSize)
	stream := cipher.NewCTR(block, iv)
	decrypted := make([]byte, len(data))
	stream.XORKeyStream(decrypted, data)
	return string(decrypted)
}

func (d *Decryptor) decryptPath(relPath string) string {
	parts := strings.Split(filepath.ToSlash(relPath), "/")
	for i, part := range parts {
		if part == "" {
			continue
		}
		parts[i] = d.decryptName(part)
	}
	return filepath.FromSlash(strings.Join(parts, "/"))
}

func (d *Decryptor) outputPathForInput(inputPath string, outputBase string, inputRoot string) (string, error) {
	relRaw, err := filepath.Rel(inputRoot, inputPath)
	if err != nil {
		return "", fmt.Errorf("计算相对路径失败: %w", err)
	}

	// 先尝试解密路径组件（这也会剥离 .encrypted 后缀）
	rel := d.decryptPath(relRaw)

	if rel != relRaw {
		// 如果路径发生了变化（解密了文件名或剥离了后缀），则直接使用
		return filepath.Join(outputBase, rel), nil
	}

	// 如果没有变化，且以 .encrypted 结尾，则剥离它
	if strings.HasSuffix(strings.ToLower(rel), encryptedExt) {
		rel = rel[:len(rel)-len(encryptedExt)]
	} else {
		// 既没有解密也没有后缀，追加 .decrypted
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

func (d *Decryptor) processSingle(inputPath string, outputPath string) error {
	if err := ensureParentDir(outputPath); err != nil {
		return fmt.Errorf("创建输出目录失败: %w", err)
	}
	if err := d.decryptFile(inputPath, outputPath); err != nil {
		atomic.AddInt64(&d.FailCount, 1)
		return err
	}
	if d.DeleteAfter {
		if err := os.Remove(inputPath); err != nil {
			// 删除失败不算作解密失败，但可以打印警告
			fmt.Fprintf(os.Stderr, "删除源文件失败 %s: %v\n", inputPath, err)
		}
	}
	atomic.AddInt64(&d.SuccessCount, 1)
	return nil
}

func (d *Decryptor) processRecursive(src string, dst string) error {
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}

	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}

	for _, entry := range entries {
		srcPath := filepath.Join(src, entry.Name())
		decName := d.decryptName(entry.Name())
		dstPath := filepath.Join(dst, decName)

		if entry.IsDir() {
			// 策略：如果开启了 deleteAfter 且在同一驱动器，优先重命名
			if d.DeleteAfter && srcPath != dstPath {
				if err := os.Rename(srcPath, dstPath); err == nil {
					// 重命名成功，在目标位置继续递归解密
					if err := d.processRecursive(dstPath, dstPath); err != nil {
						return err
					}
					// Remove old dir if empty (Rename moved it, so srcPath should be gone or user handles it? Rename moves it. So no need to remove.)
					continue
				}
			}

			// 否则常规递归
			if err := d.processRecursive(srcPath, dstPath); err != nil {
				return err
			}
			if d.DeleteAfter && srcPath != dstPath {
				// 清理空目录
				os.Remove(srcPath)
			}
		} else {
			isEnc := strings.HasSuffix(strings.ToLower(entry.Name()), encryptedExt) || strings.HasPrefix(entry.Name(), filenameEncryptPrefix)
			if !isEnc {
				continue
			}
			if err := d.processSingle(srcPath, dstPath); err != nil {
				fmt.Fprintf(os.Stderr, "解密失败 %s: %v\n", srcPath, err)
			}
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

	decryptor := NewDecryptor(*password, *recursive, *deleteAfter)

	if info.IsDir() {
		if *outputPath == "" {
			*outputPath = *inputPath
		}
		if !*recursive {
			fmt.Fprintln(os.Stderr, "输入为目录时需要指定 -r")
			os.Exit(2)
		}

		// 计算目标根目录
		parent := filepath.Dir(*inputPath)
		oldName := filepath.Base(*inputPath)
		decName := decryptor.decryptName(oldName)
		targetRoot := *outputPath
		if targetRoot == *inputPath {
			targetRoot = filepath.Join(parent, decName)
		}

		if *deleteAfter && *inputPath != targetRoot {
			// 尝试重命名根目录
			if err := os.Rename(*inputPath, targetRoot); err == nil {
				*inputPath = targetRoot
			}
		}

		if err := decryptor.processRecursive(*inputPath, targetRoot); err != nil {
			fmt.Fprintln(os.Stderr, "解密失败:", err)
			os.Exit(1)
		}

	} else {
		outputBase := *outputPath
		if outputBase == "" {
			outputBase = filepath.Dir(*inputPath)
		}
		fileOut := outputBase
		// Check if outputBase is a directory
		if outInfo, err := os.Stat(outputBase); err == nil && outInfo.IsDir() {
			outPath, err := decryptor.outputPathForInput(*inputPath, outputBase, filepath.Dir(*inputPath))
			if err != nil {
				fmt.Fprintln(os.Stderr, "计算输出路径失败:", err)
				os.Exit(1)
			}
			fileOut = outPath
		}

		if err := decryptor.processSingle(*inputPath, fileOut); err != nil {
			fmt.Fprintln(os.Stderr, "解密失败:", err)
			os.Exit(1)
		}
	}

	// Output stats
	fmt.Printf("解密完成：成功 %d", decryptor.SuccessCount)
	if decryptor.FailCount > 0 {
		fmt.Printf("，失败 %d", decryptor.FailCount)
	}
	fmt.Println()
}
