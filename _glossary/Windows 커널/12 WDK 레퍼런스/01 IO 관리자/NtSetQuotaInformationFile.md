---
title: "NtSetQuotaInformationFile"
ko: "파일 할당량 정보 설정"
kind: function
summary: "NtSetQuotaInformationFile 루틴은 FileHandle 매개변수와 연결된 볼륨의 할당량 항목을 변경한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[IO_STATUS_BLOCK]]", "[[IoCheckQuotaBufferValidity]]", "[[NtQueryQuotaInformationFile]]", "[[ZwSetQuotaInformationFile]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntsetquotainformationfile"
---

## 공식 설명

> The NtSetQuotaInformationFile routine changes quota entries for the volume associated with the FileHandle parameter.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 7 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileHandle` | in | A handle for the file object that represents the file or volume for which the quota information is to be modified. |  |
| `IoStatusBlock` | out | The address of the caller's I/O status block. |  |
| `Buffer` | in | A buffer containing the new quota entries that should be applied to the volume. |  |
| `Length` | in | The length in bytes of the buffer. |  |

## 반환값

The NtSetQuotaInformationFile routine returns STATUS_SUCCESS or an appropriate NTSTATUS value such as one of the following: | Return code | Description | | ----------- | ----------- | | STATUS_INSUFFICIENT_RESOURCES | There were insufficient resources to complete the operation.

## 출처

- Microsoft Learn: [NtSetQuotaInformationFile](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntsetquotainformationfile)
