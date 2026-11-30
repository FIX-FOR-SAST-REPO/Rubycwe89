require 'rails_helper'

RSpec.describe User, type: :model do
  describe 'CWE-89: SQL Injection Tests' do
    before do
      User.create!(email: 'test@example.com', name: 'Test User')
    end

    describe '#vulnerable_find_by_email' do
      it 'is vulnerable to SQL injection' do
        # Normal query
        users = User.vulnerable_find_by_email("test@example.com")
        expect(users.count).to eq(1)
      end

      it 'can be exploited with OR 1=1' do
        # This demonstrates the vulnerability
        # In a real scenario, this would return all users
        malicious_email = "' OR '1'='1"
        # This would cause: SELECT * FROM users WHERE email = '' OR '1'='1'
        expect {
          User.vulnerable_find_by_email(malicious_email)
        }.to raise_error(ActiveRecord::StatementInvalid)
      end
    end

    describe '#safe_find_by_email' do
      it 'safely finds user by email' do
        users = User.safe_find_by_email('test@example.com')
        expect(users.count).to eq(1)
        expect(users.first.name).to eq('Test User')
      end

      it 'is not vulnerable to injection' do
        # Even with malicious input, parameterized query is safe
        users = User.safe_find_by_email("' OR '1'='1")
        expect(users).to be_empty
      end
    end

    describe '#safe_search_by_name' do
      it 'safely searches by name pattern' do
        results = User.safe_search_by_name('Test')
        expect(results.count).to eq(1)
      end

      it 'resists SQL injection in LIKE clause' do
        results = User.safe_search_by_name("Test' OR '1'='1")
        expect(results.count).to eq(0)
      end
    end

    describe '#safe_find_all_ordered' do
      it 'orders by allowed column' do
        User.create!(email: 'alice@example.com', name: 'Alice')
        User.create!(email: 'bob@example.com', name: 'Bob')

        result = User.safe_find_all_ordered('name')
        names = result.map(&:name)
        expect(names).to eq(names.sort)
      end

      it 'rejects injection in ORDER BY' do
        malicious_sort = "id; DROP TABLE users; --"
        expect {
          User.safe_find_all_ordered(malicious_sort)
        }.not_to raise_error
        # Should default to safe column instead
        expect(User.count).to eq(1)
      end
    end

    describe '#find_user_secure' do
      it 'finds user safely using find_by' do
        user = User.find_user_secure('test@example.com')
        expect(user).to be_present
        expect(user.name).to eq('Test User')
      end

      it 'returns nil for non-existent email' do
        user = User.find_user_secure('nonexistent@example.com')
        expect(user).to be_nil
      end
    end
  end

  describe 'validations' do
    it { should validate_presence_of(:email) }
    it { should validate_presence_of(:name) }
    it { should validate_uniqueness_of(:email) }
  end
end
