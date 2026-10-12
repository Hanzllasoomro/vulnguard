// Deliberately vulnerable code samples used by the "Load sample" button.
// Each demonstrates a classic weakness for its language.

export const SAMPLES = {
  python: `import sqlite3

def get_user(conn, username):
    # CWE-89: SQL Injection via string concatenation
    query = "SELECT * FROM users WHERE name = '" + username + "'"
    cur = conn.cursor()
    cur.execute(query)
    return cur.fetchall()
`,

  c: `#include <string.h>
#include <stdio.h>

void copy_input(char *input) {
    char buffer[16];
    /* CWE-120: strcpy with no bounds check -> stack buffer overflow */
    strcpy(buffer, input);
    printf("%s\\n", buffer);
}
`,

  cpp: `#include <vector>
#include <iostream>

int read_at(const std::vector<int>& v, int i) {
    // CWE-125: unchecked index -> out-of-bounds read
    return v[i];
}

int main() {
    std::vector<int> data{1, 2, 3};
    std::cout << read_at(data, 99) << std::endl;
}
`,

  java: `import java.sql.*;

public class UserDao {
    public ResultSet find(Connection conn, String name) throws SQLException {
        // CWE-89: SQL Injection via Statement + concatenation
        Statement st = conn.createStatement();
        String sql = "SELECT * FROM users WHERE name = '" + name + "'";
        return st.executeQuery(sql);
    }
}
`,

  go: `package main

import (
    "database/sql"
    "net/http"
)

func getUser(db *sql.DB, r *http.Request) (*sql.Rows, error) {
    name := r.URL.Query().Get("name")
    // CWE-89: SQL Injection via string concatenation into db.Query
    query := "SELECT * FROM users WHERE name = '" + name + "'"
    return db.Query(query)
}
`,

  javascript: `const { exec } = require('child_process')

function renderName(el, name) {
    // CWE-79: XSS via innerHTML with untrusted input
    el.innerHTML = '<h1>Hello ' + name + '</h1>'
}

function ping(host) {
    // CWE-78: OS Command Injection via string concatenation
    exec('ping -c 1 ' + host, (err, stdout) => console.log(stdout))
}
`,

  typescript: `import { Pool } from 'pg'

async function findUser(pool: Pool, name: string) {
    // CWE-89: SQL Injection via template string concatenation
    const query = \`SELECT * FROM users WHERE name = '\${name}'\`
    const res = await pool.query(query)
    return res.rows
}
`,

  php: `<?php
function get_user($conn) {
    $name = $_GET['name'];
    // CWE-89: SQL Injection via unsanitised $_GET into mysqli_query
    $sql = "SELECT * FROM users WHERE name = '" . $name . "'";
    $result = mysqli_query($conn, $sql);
    return mysqli_fetch_all($result);
}
?>
`,

  ruby: `class Report
  def initialize(name)
    @name = name
  end

  def generate
    # CWE-78: OS Command Injection via string interpolation into system()
    system("tar -czf backup.tar.gz " + @name)
  end

  def find(model)
    # CWE-89: SQL Injection via string interpolation into .where
    model.where("name = '#{@name}'")
  end
end
`,

  csharp: `using System.Data.SqlClient;

public class UserRepository {
    public SqlDataReader Find(SqlConnection conn, string name) {
        // CWE-89: SQL Injection via SqlCommand string concatenation
        string sql = "SELECT * FROM users WHERE name = '" + name + "'";
        var cmd = new SqlCommand(sql, conn);
        return cmd.ExecuteReader();
    }
}
`,
}

export const LANGUAGES = [
  { value: 'auto', label: 'Auto-detect' },
  { value: 'python', label: 'Python' },
  { value: 'c', label: 'C' },
  { value: 'cpp', label: 'C++' },
  { value: 'java', label: 'Java' },
  { value: 'go', label: 'Go' },
  { value: 'javascript', label: 'JavaScript' },
  { value: 'typescript', label: 'TypeScript' },
  { value: 'php', label: 'PHP' },
  { value: 'ruby', label: 'Ruby' },
  { value: 'csharp', label: 'C#' },
]

export const LANG_LABELS = {
  auto: 'Auto-detect',
  python: 'Python',
  c: 'C',
  cpp: 'C++',
  java: 'Java',
  go: 'Go',
  javascript: 'JavaScript',
  typescript: 'TypeScript',
  php: 'PHP',
  ruby: 'Ruby',
  csharp: 'C#',
}
