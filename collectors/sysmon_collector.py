newest_record_id = last_seen
        insert_failed = False

        try:
            while not insert_failed:
                events = self._evt_next(query, BATCH_SIZE)
                if not events:
                    break

                for evt in events:
                    xml_str = self._evt_render(evt, win32evtlog.EvtRenderEventXml)
                    parsed = self._parse_event_xml(xml_str)
                    rec_id = parsed["record_id"]
                    ev_id = parsed["event_id"]

                    if ev_id not in target_ids:
                        newest_record_id = max(newest_record_id, rec_id)
                        continue

                    data = parsed["data"]
                    pid_raw = data.get("ProcessId") or data.get("NewProcessId")
                    pid = int(pid_raw, 0) if pid_raw else None
                    image = data.get("Image") or data.get("NewProcessName") or ""

                    if source_label == "SecurityLog" and ev_id == 4698:
                        task_name = data.get("TaskName") or "ScheduledTask"
                        proc_name = task_name.split("\\")[-1]
                        cmd = ""
                    else:
                        proc_name = image.split("\\")[-1] if image else data.get("SubjectUserName", "unknown")
                        cmd = data.get("CommandLine", "")

                    normalized = {
                        "timestamp": parsed["timestamp"],
                        "source": source_label,
                        "event_id": ev_id,
                        "process_id": pid,
                        "process_name": proc_name,
                        "image_path": image,
                        "command_line": cmd,
                        "details": data,
                    }

                    try:
                        self.db.insert_event(**normalized)
                    except Exception:
                        # Stop before advancing checkpoint so this event is retried next poll
                        insert_failed = True
                        break

                    collected.append(normalized)
                    newest_record_id = max(newest_record_id, rec_id)
        finally:
            if newest_record_id > last_seen:
                self._last_record_ids[channel] = newest_record_id
                self._save_checkpoints()