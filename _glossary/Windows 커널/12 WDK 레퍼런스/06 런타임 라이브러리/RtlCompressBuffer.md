---
title: "RtlCompressBuffer"
ko: "버퍼 압축"
kind: function
summary: "RtlCompressBuffer 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
related: ["[[RtlDecompressBuffer]]", "[[RtlDecompressFragment]]", "[[RtlGetCompressionWorkSpaceSize]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcompressbuffer"
---

## 공식 설명

> Learn more about the RtlCompressBuffer function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CompressionFormatAndEngine` | in | A bitmask that specifies the compression format and engine type. |  |
| `UncompressedBuffer` | in | A pointer to a caller-allocated buffer (allocated from paged or non-paged pool) that contains the data to be compressed. |  |
| `UncompressedBufferSize` | in | The size, in bytes, of the UncompressedBuffer buffer. |  |
| `CompressedBuffer` | out | A pointer to a caller-allocated buffer (allocated from paged or non-paged pool) that receives the compressed data. |  |
| `CompressedBufferSize` | in | The size, in bytes, of the CompressedBuffer buffer. |  |
| `UncompressedChunkSize` | in | The chunk size to use when compressing the UncompressedBuffer buffer. |  |
| `FinalCompressedSize` | out | A pointer to a caller-allocated variable that receives the size, in bytes, of the compressed data stored in CompressedBuffer. |  |
| `WorkSpace` | in | A pointer to a caller-allocated work space buffer used by the RtlCompressBuffer function during compression. | [[RtlGetCompressionWorkSpaceSize]] |

## 반환값

RtlCompressBuffer returns an appropriate error status value, such as one of the following. | Return code | Description | | ----------- | ----------- | | STATUS_SUCCESS | The UncompressedBuffer buffer was successfully compressed. | | STATUS_BUFFER_ALL_ZEROS | The UncompressedBuffer buffer was…

## 출처

- Microsoft Learn: [RtlCompressBuffer](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcompressbuffer)
