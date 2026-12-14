---
title: "RtlGetCompressionWorkSpaceSize"
ko: "압축 작업 공간 크기 조회"
kind: function
summary: "RtlGetCompressionWorkSpaceSize 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Run-Time Library]]"
related: ["[[RtlCompressBuffer]]", "[[RtlDecompressBuffer]]", "[[RtlDecompressFragment]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgetcompressionworkspacesize"
---

## 공식 설명

> Learn more about the RtlGetCompressionWorkSpaceSize function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CompressionFormatAndEngine` | in | Bitmask specifying the compression format and engine type. |  |
| `CompressBufferWorkSpaceSize` | out | A pointer to a caller-allocated buffer receiving the size, in bytes, required to compress a buffer. | [[RtlCompressBuffer]] |
| `CompressFragmentWorkSpaceSize` | out | A pointer to a caller-allocated buffer receiving the size, in bytes, required to decompress a compressed buffer to a fragment. | [[RtlDecompressFragment]] |

## 반환값

RtlGetCompressionWorkSpaceSizereturns an appropriate error status, such as one of the following: | Return code | Description | | ----------- | ----------- | | STATUS_SUCCESS | The required buffer sizes, in bytes, were successfully returned. | | STATUS_INVALID_PARAMETER | An invalid compression…

## 출처

- Microsoft Learn: [RtlGetCompressionWorkSpaceSize](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgetcompressionworkspacesize)
