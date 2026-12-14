---
title: "RtlIsPartialPlaceholderFileInfo"
ko: "파일 정보로 플레이스홀더 확인"
kind: function
summary: "RtlIsPartialPlaceholderFileInfo 루틴은 NtQueryInformationFile 또는 NtQueryDirectoryFile이 반환한 정보를 기반으로 파일이 알려진 유형의 플레이스홀더인지 판별한다."
defined_in: "ntifs.h"
decl: ntifs
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlispartialplaceholderfileinfo"
---

## 공식 설명

> The RtlIsPartialPlaceholderFileInfo routine determines if a file is a known type of placeholder, based on the information returned by NtQueryInformationFile or NtQueryDirectoryFile.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| 최소 지원 | Windows 10, version 1709. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `InfoBuffer` | in | Specifies a pointer to a caller-allocated buffer which contains information about the file object. |  |
| `InfoClass` | in | Specifies which File Information class to use to query InfoBuffer. |  |
| `IsPartialPlaceholder` | out | IsPartialPlaceholder is a pointer to a boolean which returns TRUE if the file or directory is a placeholder. |  |

## 반환값

Returns STATUS_SUCCESS if IsPartialPlaceholder is valid and not undefined.

## 출처

- Microsoft Learn: [RtlIsPartialPlaceholderFileInfo](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlispartialplaceholderfileinfo)
