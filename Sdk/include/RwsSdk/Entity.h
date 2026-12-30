#pragma once

#include <map>
#include <memory>
#include <string>
#include <type_traits>

#include "TK4CPP/JSON/Value.h"

namespace rws
{
	class Entity;

	class Role;
	class RoleSet;
	class User;
	class UserSet;
	class Group;
	class GroupSet;

	class EntitySerializer
	{
	public:
		virtual void visit(Role& element) = 0;
		virtual void visit(User& element) = 0;
		virtual void visit(Group& element) = 0;
		virtual void visit(RoleSet& element) = 0;
		virtual void visit(UserSet& element) = 0;
		virtual void visit(GroupSet& element) = 0;
	};

	/*class EntitySetSerializer {
	public:
		virtual void visit(RoleSet& element) = 0;
	};*/

	class EntityJsonSerializer : public EntitySerializer
	{
	public:
		void visit(Role& element) override;
		void visit(User& element) override;
		void visit(Group& element) override;
		void visit(RoleSet& element) override;
		void visit(UserSet& element) override;
		void visit(GroupSet& element) override;

		/// Value produced by the last visit() call.
		const TK4CPP::JSON::Value& result() const { return m_current; }
	private:
		TK4CPP::JSON::Value m_current;
	};

	class Entity
	{
	public:
		// Public so that the derived classes can be built with the factory methods below.
		Entity(const std::string& name);
		Entity(const std::string& name, const std::string& descr);
		virtual ~Entity() = default;

		template<typename T,
			typename = std::enable_if_t<std::is_base_of_v<Entity, T>>>
		static std::shared_ptr<T> create(const std::string& name)
		{
			return std::shared_ptr<T>(new T(name));
		}

		template<typename T,
			typename = std::enable_if_t<std::is_base_of_v<Entity, T>>>
		static std::shared_ptr<T> create(const std::string& name, const std::string& descr)
		{
			return std::shared_ptr<T>(new T(name, descr));
		}

		const std::string& getName();
		const std::string& getDescr();
		void setDescr(const std::string& descr);
		virtual void accept(EntitySerializer& visitor) = 0;
	private:
		std::string m_name{ "" };
		std::string m_descr{ "" };
	};

	template<typename T>
	class EntitySet
	{
	public:
		EntitySet() {};
		std::shared_ptr<T> add(std::shared_ptr<T> elem)
		{
			m_map.emplace(elem->getName(), elem);
			return elem;
		}

		bool has(const std::string& key)
		{
			return m_map.contains(key);
		}

		std::shared_ptr<T> get(const std::string& key)
		{
			return		has(key)
				? m_map[key]
				: nullptr;
		}

		std::map<std::string, std::shared_ptr<T>>::iterator begin() { return m_map.begin(); }
		std::map<std::string, std::shared_ptr<T>>::iterator end() { return m_map.end(); }

		virtual void accept(EntitySerializer& visitor) = 0;
	private:
		std::map<std::string, std::shared_ptr<T>> m_map;

	};

	class Role : public Entity
	{
	public:
		using Entity::Entity;
		void accept(EntitySerializer& visitor) override;
	};

	class RoleSet : public EntitySet<Role>
	{

	public:
		void accept(EntitySerializer& visitor) override;

	};

	class User : public Entity
	{
	public:
		using Entity::Entity;
		std::shared_ptr<RoleSet> getRoles();
		bool hasRole(const std::string& rolename);
		bool addRole(std::shared_ptr<Role> role);
		void accept(EntitySerializer& visitor) override;

	private:
		std::shared_ptr<RoleSet> m_roles{ new RoleSet() };
	};

	class UserSet : public EntitySet<User>
	{

	public:
		void accept(EntitySerializer& visitor) override;

	};

	class Group : public Entity
	{
	public:
		using Entity::Entity;
		std::shared_ptr<UserSet> getUsers();
		bool hasUser(const std::string& rolename);
		bool addUser(std::shared_ptr<User> role);
		void accept(EntitySerializer& visitor) override;

	private:
		std::shared_ptr<UserSet> m_users{ new UserSet() };
	};

	class GroupSet : public EntitySet<Group>
	{

	public:
		void accept(EntitySerializer& visitor) override;

	};
}