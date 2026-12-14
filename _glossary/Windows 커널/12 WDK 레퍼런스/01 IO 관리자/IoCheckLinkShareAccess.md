---
title: "IoCheckLinkShareAccess"
ko: "링크 공유 접근 확인"
kind: function
summary: "IoCheckLinkShareAccess 루틴은 파일 시스템 드라이버(FSD) 또는 기타 최상위 드라이버가 파일 객체에 대한 링크 공유 접근이 허용되는지 확인하기 위해 호출한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[FILE_OBJECT]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iochecklinkshareaccess"
---

## 공식 설명

> The IoCheckLinkShareAccess routine is called by file system drivers (FSDs) or other highest-level drivers to check whether link shared access to a file object is permitted.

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
| `FileObject` | in, out, optional | A pointer to the file object for which to check access for the current open request. |  |
| `ShareAccess` | in, out, optional | A pointer to the common share-access data structure that is associated with FileObject. |  |
| `LinkShareAccess` | in, out, optional | A pointer to the common link share-access data structure (LINK_SHARE_ACCESS) that is associated with FileObject. |  |
| `IoShareAccessFlags` | in | A bitmask of these flags: IO_SHARE_ACCESS_NO_WRITE_PERMISSION (0x80000000) specifies that the user has no write permission for the file. | [[FILE_OBJECT]] |

## 반환값

The IoCheckLinkShareAccess routine returns STATUS_SUCCESS if the requester's access to the file object is compatible with the way in which it is currently open.

## 출처

- Microsoft Learn: [IoCheckLinkShareAccess](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iochecklinkshareaccess)
