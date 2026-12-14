---
title: "NtQueryQuotaInformationFile"
ko: "파일 할당량 정보 조회"
kind: function
summary: "NtQueryQuotaInformationFile 루틴은 FileHandle 매개변수로 지정한 볼륨과 연결된 할당량 항목을 가져온다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[I/O Manager]]"
related: ["[[IO_STATUS_BLOCK]]", "[[IoCheckQuotaBufferValidity]]", "[[NtSetQuotaInformationFile]]", "[[ZwQueryQuotaInformationFile]]", "[[SID]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntqueryquotainformationfile"
---

## 공식 설명

> The NtQueryQuotaInformationFile routine retrieves quota entries associated with the volume specified by the FileHandle parameter.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 7 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileHandle` | in | A handle for the file object that represents the file or volume for which the quota information is requested. |  |
| `IoStatusBlock` | out | The address of the caller's I/O status block. |  |
| `Buffer` | out | A buffer to receive the quota information for the volume. |  |
| `Length` | in | The length in bytes of the buffer. |  |
| `ReturnSingleEntry` | in | A Boolean value that indicates if only a single entry should be returned rather than filling the buffer with as many entries as possible. |  |
| `SidList` | in, optional | An optional list of SIDs whose quota information is to be returned. |  |
| `SidListLength` | in | The length in bytes of the SID list, if one was specified. | [[SID]] |
| `StartSid` | in, optional | An optional pointer to the SID of the entry at which to begin scanning the quota information. | [[SID]] |
| `RestartScan` | in | A Boolean value that indicates whether the scan of the quota information is to be restarted from the beginning. |  |

## 반환값

The NtQueryQuotaInformationFile routine returns STATUS_SUCCESS if at least one FILE_QUOTA_INFORMATION structure is returned in the Buffer parameter or an appropriate NTSTATUS value such as one of the following: | Return code | Description | | ----------- | ----------- | |…

## 출처

- Microsoft Learn: [NtQueryQuotaInformationFile](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntqueryquotainformationfile)
