---
title: "IoSetLinkShareAccess"
ko: "링크 공유 접근 권한 설정"
kind: function
summary: "IoSetLinkShareAccess 루틴은 지정한 파일 객체의 링크 공유에 대한 접근 권한을 설정한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetlinkshareaccess"
---

## 공식 설명

> The IoSetLinkShareAccess routine sets the access rights for link sharing the specified file object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 라이브러리 | Ntoskrnl.lib |
| 최소 지원 | Windows 10, version 1709 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DesiredAccess` | in | Specifies an ACCESS_MASK value that indicates the desired type of access to the given file object. |  |
| `DesiredShareAccess` | in | Specifies the desired type of shared access to the file object for the current open request. |  |
| `FileObject` | in, out | A pointer to the file object for which to check access for the current open request. |  |
| `ShareAccess` | in, out | A pointer to the common share-access data structure that is associated with FileObject. |  |
| `LinkShareAccess` | in, out, optional | A pointer to the common link share-access data structure (LINK_SHARE_ACCESS) that is associated with FileObject. |  |
| `IoShareAccessFlags` | in | A bitmask of these flags: IO_SHARE_ACCESS_NO_WRITE_PERMISSION (0x80000000) specifies that the user has no write permission for the file. |  |

## 출처

- Microsoft Learn: [IoSetLinkShareAccess](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetlinkshareaccess)
