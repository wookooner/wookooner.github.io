---
title: "IoUpdateShareAccess"
ko: "공유 접근 갱신"
kind: function
summary: "IoUpdateShareAccess 루틴은 지정한 파일 객체의 공유 접근을 갱신하며, 보통 파일을 열 때 사용한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioupdateshareaccess"
---

## 공식 설명

> The IoUpdateShareAccess routine updates the share access for the given file object, usually when the file is being opened.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileObject` | in | Pointer to a referenced file object representing the file or associated device object for which to update the share access. |  |
| `ShareAccess` | in, out | Pointer to the common SHARE_ACCESS structure associated with the FileObject. |  |

## 출처

- Microsoft Learn: [IoUpdateShareAccess](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioupdateshareaccess)
