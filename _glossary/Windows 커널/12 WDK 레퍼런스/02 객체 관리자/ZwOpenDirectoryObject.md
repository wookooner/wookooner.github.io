---
title: "ZwOpenDirectoryObject"
ko: "디렉터리 객체 열기"
kind: function
summary: "ZwOpenDirectoryObject 루틴은 기존 디렉터리 객체를 연다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Object Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwopendirectoryobject"
---

## 공식 설명

> The ZwOpenDirectoryObject routine opens an existing directory object.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DirectoryHandle` | out | Handle for the newly opened directory object. |  |
| `DesiredAccess` | in | An ACCESS_MASK structure specifying the requested types of access being requested for this directory object. |  |
| `ObjectAttributes` | in | Specified attributes for the directory object supplied by the caller. |  |

## 반환값

ZwOpenDirectoryObject returns STATUS_SUCCESS or an appropriate error status.

## 출처

- Microsoft Learn: [ZwOpenDirectoryObject](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwopendirectoryobject)
