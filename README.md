# Ruby CWE-89 Consolidated Test Cases

This repository contains multiple examples of **CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')** vulnerabilities in Ruby applications.

## CWE Description

CWE-89 occurs when user-controlled input is included in SQL queries without proper sanitization or parameterization, allowing attackers to:
- Bypass authentication
- Access unauthorized data
- Modify or delete data
- Execute administrative operations

## Vulnerable Examples

### Example 1: String Concatenation (VULNERABLE)
**File:** `app/models/user_model.rb`

```ruby
# VULNERABLE: Direct string concatenationf
def find_user_by_email(email)
  User.find_by_sql("SELECT * FROM users WHERE email = '#{email}'")
end
```

### Example 2: Dynamic Query Building (VULNERABLE)
**File:** `app/controllers/search_controller.rb`

```ruby
# VULNERABLE: String interpolation in where clause
def search_users(name)
  User.where("name LIKE '#{name}%'")
end
```

### Example 3: Order By Injection (VULNERABLE)
**File:** `app/controllers/products_controller.rb`

```ruby
# VULNERABLE: User input in order clause
def list_products(sort_by)
  Product.all.order(sort_by)
end
```

## Fixed Examples

### Example 1 Fixed: Parameterized Queries
```ruby
# FIXED: Use parameterized queries
def find_user_by_email(email)
  User.find_by_sql("SELECT * FROM users WHERE email = ?", [email])
end
```

### Example 2 Fixed: Safe Query Methods
```ruby
# FIXED: Use ActiveRecord methods with sanitization
def search_users(name)
  User.where("name LIKE ?", "#{name}%")
end
```

### Example 3 Fixed: Whitelist Sort Parameters
```ruby
# FIXED: Whitelist allowed columns
def list_products(sort_by)
  allowed_columns = ['name', 'price', 'created_at']
  column = allowed_columns.include?(sort_by) ? sort_by : 'name'
  Product.all.order(column)
end
```

## Running Tests

```bash
bundle install
bundle exec rspec
```

## Remediation Strategies

1. **Parameterized Queries**: Always use prepared statements with placeholders
2. **ActiveRecord Methods**: Prefer ORM methods over raw SQL
3. **Input Validation**: Validate and whitelist user input
4. **Stored Procedures**: Use stored procedures with parameters
5. **Least Privilege**: Use database users with minimal permissions

## References

- [CWE-89 on MITRE](https://cwe.mitre.org/data/definitions/89.html)
- [OWASP SQL Injection](https://owasp.org/www-community/attacks/SQL_Injection)
- [Rails SQL Injection Prevention](https://guides.rubyonrails.org/security.html#sql-injection)
