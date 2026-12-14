---
title: "RtlDecompressBufferEx2"
ko: "버퍼 압축 해제(확장2)"
kind: function
summary: "RtlDecompressBufferEx2 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
related: ["[[RtlCompressBuffer]]", "[[RtlDecompressBuffer]]", "[[RtlDecompressBufferEx]]", "[[RtlDecompressFragment]]", "[[RtlDecompressFragmentEx]]", "[[RtlGetCompressionWorkSpaceSize]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtldecompressbufferex2"
---

## 공식 설명

> Learn more about the RtlDecompressBufferEx2 function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 10 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CompressionFormat` | in | A bitmask that specifies the compression format of the compressed buffer. |  |
| `UncompressedBuffer` | out | A pointer to a caller-allocated buffer (allocated from a paged or non-paged pool) that receives the decompressed data from CompressedBuffer. |  |
| `UncompressedBufferSize` | in | The size, in bytes, of the UncompressedBuffer buffer. |  |
| `CompressedBuffer` | in | A pointer to the buffer that contains the data to decompress. |  |
| `CompressedBufferSize` | in | The size, in bytes, of the CompressedBuffer buffer. |  |
| `UncompressedChunkSize` | in | The size, in bytes, of each chunk within the compression buffer. |  |
| `FinalUncompressedSize` | out | A pointer to a caller-allocated variable that receives the size, in bytes, of the decompressed data stored in UncompressedBuffer. |  |
| `WorkSpace` | in, optional | A pointer to a caller-allocated work space buffer used by the RtlDecompressBufferEx2 function during decompression. | [[RtlGetCompressionWorkSpaceSize]] |

## 반환값

RtlDecompressBufferEx2 returns an appropriate error status value, such as one of the following. | Return code | Description | | ----------- | ----------- | | STATUS_SUCCESS | The CompressedBuffer buffer was successfully decompressed. | | STATUS_INVALID_PARAMETER | An invalid compression format was…

## 출처

- Microsoft Learn: [RtlDecompressBufferEx2](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtldecompressbufferex2)
