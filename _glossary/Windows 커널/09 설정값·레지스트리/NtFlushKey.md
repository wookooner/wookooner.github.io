---
title: "NtFlushKey"
ko: "레지스트리 변경분 기록 요청"
kind: "function"
aliases: []
summary: "키가 속한 하이브의 변경 사항을 영구 저장소에 반영하도록 요청한다."
defined_in: "NT 레지스트리 서비스"
related: ["[[Configuration Manager]]"]
status: "draft"
---

## 어떻게 쓰이나

키가 속한 하이브의 변경 사항을 영구 저장소에 반영하도록 요청한다.

## 헷갈리는 점

핸들을 닫는 동작과 데이터 기록 완료를 기다리는 동작은 다르다.

## 확인 방법

수집 문헌 008번(「The Windows Registry Adventure #4: Hives and the registry layout」)에서 이 용례를 확인할 수 있다. 배경: [Windows 레지스트리 개요](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry).
