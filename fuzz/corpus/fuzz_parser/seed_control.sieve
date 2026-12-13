require ["fileinto", "envelope"]; if allof (not false, anyof (true, envelope :is "from" "")) { fileinto "Inbox"; } elsif true { keep; } else { discard; }
