---
title: "ZwCreateDirectoryObject"
ko: "디렉터리 객체 생성/열기"
kind: function
summary: "ZwCreateDirectoryObject 루틴은 객체 디렉터리 객체를 만들거나 연다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Object Manager]]"
related: ["[[ZwClose]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwcreatedirectoryobject"
---

## 공식 설명

> The ZwCreateDirectoryObject routine creates or opens an object-directory object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DirectoryHandle` | out | Pointer to a HANDLE variable that receives a handle to the object directory. |  |
| `DesiredAccess` | in | Specifies an ACCESS_MASK value that determines the requested access to the object. |  |
| `ObjectAttributes` | in | Pointer to an OBJECT_ATTRIBUTES structure that contains the object's attributes, which you must have already initialized by calling InitializeObjectAttributes. |  |

## 반환값

ZwCreateDirectoryObject returns an NTSTATUS value.

## 출처

- Microsoft Learn: [ZwCreateDirectoryObject](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwcreatedirectoryobject)
