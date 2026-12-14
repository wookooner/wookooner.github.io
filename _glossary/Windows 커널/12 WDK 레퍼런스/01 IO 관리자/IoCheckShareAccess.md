---
title: "IoCheckShareAccess"
ko: "공유 접근 확인"
kind: function
summary: "IoCheckShareAccess 루틴은 파일 시스템 드라이버(FSD) 또는 기타 최상위 드라이버가 파일 객체에 대한 공유 접근이 허용되는지 확인하기 위해 호출한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iocheckshareaccess"
---

## 공식 설명

> The IoCheckShareAccess routine is called by file system drivers (FSDs) or other highest-level drivers to check whether shared access to a file object is permitted.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DesiredAccess` | in | Specifies an ACCESS_MASK value that indicates the desired type of access to the given FileObject for the current open request. |  |
| `DesiredShareAccess` | in | Specifies the desired type of shared access to FileObject for the current open request. |  |
| `FileObject` | in, out | Pointer to the file object for which to check access for the current open request. |  |
| `ShareAccess` | in, out | Pointer to the common share-access data structure associated with FileObject. |  |
| `Update` | in | Specifies whether to update the share-access status for FileObject. |  |

## 반환값

IoCheckShareAccess returns STATUS_SUCCESS if the requester's access to the file object is compatible with the way in which it is currently open.

## 출처

- Microsoft Learn: [IoCheckShareAccess](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iocheckshareaccess)
