---
title: "RtlGetPersistedStateLocation"
ko: "영구 상태 위치 조회"
kind: function
summary: "리디렉션 맵에서 지정한 SourceID의 리디렉션된 위치를 가져온다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlgetpersistedstatelocation"
---

## 공식 설명

> Retrieves the redirected location for the specified SourceID from the redirection map.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 10, version 1803 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SourceID` | _In_ | The identifier to lookup in the redirection map. |  |
| `CustomValue` | _In_opt_ | Optional. |  |
| `DefaultPath` | _In_opt_ | Optional. |  |
| `StateLocationType` | _In_ | A STATE_LOCATION_TYPE-type value that indicates the type of State to look up; registry or file system. |  |
| `TargetPath` | _In_ | A pointer to a Unicode string that receives the value. |  |
| `BufferLengthIn` | _In_ | The size of the string pointed to by _TargetPath_, in bytes. |  |
| `BufferLengthOut` | _Out_opt_ | Optional. |  |

## 반환값

Returns an NTSTATUS value that indicates the success of failure of the operation.

## 출처

- Microsoft Learn: [RtlGetPersistedStateLocation](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlgetpersistedstatelocation)
