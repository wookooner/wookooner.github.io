---
title: "심볼릭 링크 (객체)"
ko: "Symbolic link object"
kind: concept
aliases: ["Symbolic link", "SymbolicLink", "Symlink", "IoDeleteSymbolicLink"]
summary: "객체 네임스페이스 안의 별칭 객체. \\??\\MyDevice → \\Device\\MyDevice처럼 다른 이름을 가리킨다."
related: ["[[Object namespace]]", "[[IoCreateSymbolicLink]]", "[[DEVICE_OBJECT]]"]
status: draft
---

## 어떻게 쓰이나

- 드라이버는 [[IoCreateSymbolicLink]]로 `\??\이름` → `\Device\이름` 링크를 만들어 사용자 모드가 `CreateFile("\\.\이름")`으로 열 수 있게 한다.
- 드라이브 문자 `C:`도 `\??\C:` → `\Device\HarddiskVolumeN` 링크다.

## 헷갈리는 점

- 파일 시스템의 심볼릭 링크(NTFS reparse point)와 다른 개념이다. 둘 다 "링크" 공격(경로 리다이렉션)에 쓰이지만 계층이 다르다.
- 드라이버를 내릴 때 `IoDeleteSymbolicLink`로 지워야 한다.

## 확인 방법

- [[WinObj]]의 `GLOBAL??`, WinDbg `!object \GLOBAL??\<이름>`
