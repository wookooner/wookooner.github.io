---
title: "IoSetShareAccess"
ko: "공유 접근 권한 설정"
kind: function
summary: "IoSetShareAccess 루틴은 지정한 파일 객체의 공유에 대한 접근 권한을 설정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetshareaccess"
---

## 공식 설명

> The IoSetShareAccess routine sets the access rights for sharing the given file object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DesiredAccess` | in | Specifies an ACCESS_MASK value that represents the type of access requested for the FileObject. |  |
| `DesiredShareAccess` | in | Specifies the type of share access to be set for the file object. |  |
| `FileObject` | in, out | Pointer to the file object whose share access is being set or reset. |  |
| `ShareAccess` | out | Pointer to the SHARE_ACCESS structure associated with FileObject. |  |

## 출처

- Microsoft Learn: [IoSetShareAccess](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetshareaccess)
