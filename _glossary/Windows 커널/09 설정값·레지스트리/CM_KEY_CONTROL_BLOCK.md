---
title: "CM_KEY_CONTROL_BLOCK"
ko: "레지스트리 키 제어 블록"
kind: "struct"
aliases: ["Key control block"]
summary: "Configuration Manager가 열린 키의 공통 상태를 관리하는 내부 구조체다."
defined_in: "Configuration Manager 내부 형식"
related: ["[[Configuration Manager]]"]
status: "draft"
---

## 어떻게 쓰이나

Configuration Manager가 열린 키의 공통 상태를 관리하는 내부 구조체다.

## 헷갈리는 점

프로세스별 핸들 값이나 디스크 상의 키 노드 그 자체가 아니다. 내부 레이아웃은 빌드에 따라 다르다.

## 확인 방법

수집 문헌 007번(「The Windows Registry Adventure #3: Learning resources」)에서 이 용례를 확인할 수 있다. 배경: [Windows 레지스트리 개요](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry).
