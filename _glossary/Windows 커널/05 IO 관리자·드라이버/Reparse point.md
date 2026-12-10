---
title: "리파스 포인트"
ko: "Reparse point"
kind: concept
aliases: ["Reparse point", "Mount point", "마운트 포인트", "Junction", "정션", "REPARSE_DATA_BUFFER", "IO_REPARSE_TAG_MOUNT_POINT", "IO_REPARSE_TAG_SYMLINK", "STATUS_REPARSE", "STATUS_STOPPED_ON_SYMLINK", "NTFS symbolic link"]
summary: "NTFS 파일·디렉터리에 붙는 태그+데이터. 열 때 파일 시스템이 STATUS_REPARSE를 돌려 경로를 다른 곳으로 바꾼다(마운트 포인트, NTFS 심볼릭 링크 등)."
defined_in: "ntifs.h · REPARSE_DATA_BUFFER, IO_REPARSE_TAG_*"
related: ["[[Symbolic link]]", "[[NtFsControlFile]]", "[[IoCreateFile]]", "[[File system driver]]", "[[ECP]]"]
status: draft
---

## 어떻게 쓰이나

- 만들기: `FSCTL_SET_REPARSE_POINT`(→ [[NtFsControlFile]]). 태그로 종류를 구분한다: `IO_REPARSE_TAG_MOUNT_POINT`(마운트 포인트/정션), `IO_REPARSE_TAG_SYMLINK`(NTFS 심볼릭 링크).
- 열다가 만나면 파일 시스템이 `STATUS_REPARSE`와 새 경로를 돌려주고, 이름 조회를 다시 한다.
- `IO_STOP_ON_SYMLINK`로 열면 심볼릭 링크에서 멈추고 `STATUS_STOPPED_ON_SYMLINK`와 `REPARSE_DATA_BUFFER`를 돌려받는다. SMB 서버가 링크 정보를 클라이언트에 넘길 때 쓴다. → [[IoCreateFile]]

## 헷갈리는 점

- [[Symbolic link]](Object Manager 객체)와 다르다. 이건 **파일 시스템** 쪽 링크다.
- 커널은 마운트 포인트 대상을 디스크·CD-ROM·테이프 장치로 제한한다. SMBv2 서버(CVE-2018-0749)는 `SrvGraftName`이 새 절대 경로를 만들면서 이 제한을 다시 확인하지 않아 임의 장치를 열 수 있었다. → [[Access mode mismatch]]
- 마운트 포인트는 디렉터리에 쓰기 권한만 있으면 일반 사용자도 만들 수 있다. NTFS 심볼릭 링크는 기본적으로 `SeCreateSymbolicLinkPrivilege`가 필요하다.

## 확인 방법

- `fsutil reparsepoint query <경로>`, `dir /AL`
