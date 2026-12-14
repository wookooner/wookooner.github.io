---
title: "RtlDecompressFragmentEx"
ko: "프래그먼트 압축 해제(확장)"
kind: function
summary: "RtlDecompressFragmentEx 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
related: ["[[RtlCompressBuffer]]", "[[RtlDecompressBuffer]]", "[[RtlDecompressBufferEx]]", "[[RtlDecompressBufferEx2]]", "[[RtlDecompressFragment]]", "[[RtlGetCompressionWorkSpaceSize]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtldecompressfragmentex"
---

## 공식 설명

> Learn more about the RtlDecompressFragmentEx function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 10 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CompressionFormat` | in | Bitmask specifying the compression format of the compressed buffer. |  |
| `UncompressedFragment` | out | Pointer to a caller-allocated buffer (allocated from paged or non-paged pool) receiving the decompressed data from CompressedBuffer. |  |
| `UncompressedFragmentSize` | in | The size, in bytes, of the UncompressedFragment buffer. |  |
| `CompressedBuffer` | in | A pointer to the buffer containing the data to decompress. |  |
| `CompressedBufferSize` | in | The size, in bytes, of the CompressedBuffer buffer. |  |
| `FragmentOffset` | in | The zero-based offset, in bytes, where the uncompressed fragment is being extract from. |  |
| `UncompressedChunkSize` | in | The size, in bytes, of each chunk within the compression buffer. |  |
| `FinalUncompressedSize` | out | A pointer to a caller-allocated variable which receives the size, in bytes, of the decompressed data stored in UncompressedFragment. |  |
| `WorkSpace` | in | A pointer to a caller-allocated work space buffer used by the RtlDecompressFragmentEx function during decompression. | [[RtlGetCompressionWorkSpaceSize]] |

## 반환값

RtlDecompressFragmentEx returns an appropriate NTSTATUS code, such as one of the following: | Return code | Description | | ----------- | ----------- | | STATUS_SUCCESS | The CompressedBuffer buffer was successfully decompressed into UncompressedFragment. | | STATUS_INVALID_PARAMETER | An invalid…

## 출처

- Microsoft Learn: [RtlDecompressFragmentEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtldecompressfragmentex)
